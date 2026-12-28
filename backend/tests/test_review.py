"""The Claude review: the gateway's call through the proxy, masking, that it is off until a client agreed, the daily
number, what is stored and audited, and what an incident says when no review could be made. A fake stands in for
the Anthropic client: no request leaves the test run."""

import json
import secrets
from datetime import timedelta
from types import SimpleNamespace

import anthropic
import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from cybersentinel import ai, ai_gateway, integrations, review, vault
from cybersentinel.config import get_settings
from cybersentinel.db import _sessionmaker, customer_scope
from cybersentinel.models import AiRequest, Alert, AuditLog, EgressHost, Incident, IncidentNote, Integration
from cybersentinel.routers import integrations as integrations_router

from .conftest import H, first_customer
from .test_evidence import NOW, _alert, _case, _incident

GATEWAY_TOKEN = secrets.token_urlsafe(24)    # random per run
API_KEY = "test-key-" + secrets.token_urlsafe(12)
AGREEMENT = "Service agreement, annex 4, signed 2026-12-01"
ANSWER = {"verdict": "suspicious", "lane": "fast", "confidence": "medium",
          "summary": "USER-1 ran an encoded PowerShell command on HOST-1, started by Word.",
          "reasons": ["powershell.exe was started by WINWORD.EXE on HOST-1 with an encoded command."],
          "disagreement": "An Office program starting encoded PowerShell is a hard fact.",
          "next_steps": ["Decode the command line that USER-1 ran."],
          "missing": ["Whether the document came by email."]}


class FakeClaude:
    """What the gateway uses of the Anthropic client: beta.messages.create and close."""

    def __init__(self):
        self.calls, self.closed, self.error, self.stop_reason = [], 0, None, "end_turn"
        self.answer = json.dumps(ANSWER)
        self.beta = SimpleNamespace(messages=SimpleNamespace(create=self._create))

    def _create(self, **kw):
        self.calls.append(kw)
        if self.error is not None:
            raise self.error
        refused = self.stop_reason == "refusal"
        return SimpleNamespace(
            stop_reason=self.stop_reason, model="claude-opus-5-5", _request_id="req_test",
            stop_details=SimpleNamespace(category="cyber", explanation="declined") if refused else None,
            content=[] if refused else [SimpleNamespace(type="thinking", thinking=""),
                                        SimpleNamespace(type="text", text=self.answer)],
            usage=SimpleNamespace(input_tokens=2100, output_tokens=380, iterations=None))

    def close(self):
        self.closed += 1


@pytest.fixture
def claude(monkeypatch, tmp_path):
    tok = tmp_path / "ai_gateway_token"
    tok.write_text(GATEWAY_TOKEN)
    s = get_settings()
    for k, v in {"ai_enabled": True, "ai_gateway_url": "http://ai-gateway:8100", "ai_gateway_token_file": str(tok),
                 "egress_proxy": "http://172.31.40.20:3128", "claude_model": "claude-opus-5-5"}.items():
        monkeypatch.setattr(s, k, v)
    fake = FakeClaude()
    fake.keys = []
    monkeypatch.setattr(ai_gateway, "_claude_client", lambda key: fake.keys.append(key) or fake)
    gw = TestClient(ai_gateway.app)

    def call(method, path, body=None, timeout=10, headers=None):   # the API's client, at the in-process gateway
        r = gw.request(method, path, json=body, headers={"X-Gateway-Token": ai._token(), **(headers or {})})
        if r.status_code >= 400:
            raise ai.AiUnavailable(str(r.json().get("detail", r.status_code)))
        return r.json()
    monkeypatch.setattr(ai, "_call", call)
    monkeypatch.setattr(vault, "read_kv", lambda path: {"connectors/claude": {"api_key": API_KEY}}[path])
    return fake, gw


def _error(kind):
    return kind.__new__(kind)     # the gateway only looks at the kind of error


def _switch_on(db, mask=1, cap=20):
    db.add(Integration(name="claude", shared=True, enabled=True, settings={}, secret_fields=["api_key"],
                       updated_by="test"))
    db.add(Integration(name="claude_review", enabled=True, updated_by="test",
                       settings={"agreement": AGREEMENT, "mask": mask, "daily_cap": cap}))
    db.add(EgressHost(host="api.anthropic.com", status="approved", requested_by="test", requested_at=NOW))
    db.commit()


def _in_lane(db, inc, lane="alert", score=61):
    inc.lane, inc.score, inc.lane_reason = lane, score, f"Score {score}."
    inc.score_factors = [{"key": "severity", "label": "Severity high", "points": 35, "detail": None}]
    db.commit()
    return inc


def _round(db, now=NOW):
    with customer_scope(first_customer(db)):
        out = review.run_once(_sessionmaker(), now)
    db.expire_all()
    return out


def test_the_gateway_asks_claude_through_the_proxy_and_never_directly(claude, monkeypatch):
    fake, gw = claude
    body = {"purpose": "incident_review", "system": "s", "prompt": "p", "format": review.SCHEMA}
    assert gw.post("/v1/claude", json=body, headers={"X-Provider-Key": API_KEY}).status_code == 401
    assert gw.post("/v1/claude", json=body, headers={"X-Gateway-Token": GATEWAY_TOKEN}).status_code == 400
    head = {"X-Gateway-Token": GATEWAY_TOKEN, "X-Provider-Key": API_KEY}
    r = gw.post("/v1/claude", json=body, headers=head)
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["model"] == "claude-opus-5-5" and json.loads(out["content"]) == ANSWER and out["fallback"] is False
    assert (out["prompt_tokens"], out["completion_tokens"], out["request_id"]) == (2100, 380, "req_test")
    sent = fake.calls[0]
    assert sent["model"] == "claude-opus-5-5" and sent["system"] == "s"
    assert sent["messages"] == [{"role": "user", "content": "p"}]
    assert sent["output_config"] == {"effort": "medium", "format": {"type": "json_schema", "schema": review.SCHEMA}}
    assert sent["betas"] == [ai_gateway.FALLBACK_BETA] and sent["fallbacks"] == "default"
    assert not {"thinking", "temperature", "top_p", "tool_choice"} & set(sent)
    assert fake.keys == [API_KEY] and fake.closed == 1 and API_KEY not in r.text

    fake.stop_reason = "refusal"
    r = gw.post("/v1/claude", json=body, headers=head)
    assert r.status_code == 422 and "declined the request (cyber)" in r.json()["detail"]
    fake.stop_reason = "max_tokens"
    assert gw.post("/v1/claude", json=body, headers=head).status_code == 502
    fake.stop_reason = "end_turn"
    for kind, status, words in ((anthropic.APIConnectionError, 504, "not reachable through the proxy"),
                                (anthropic.AuthenticationError, 502, "refused the API key"),
                                (anthropic.RateLimitError, 429, "rate limit")):
        fake.error = _error(kind)
        r = gw.post("/v1/claude", json=body, headers=head)
        assert r.status_code == status and words in r.json()["detail"]
    assert fake.closed == len(fake.calls)

    # the real client: built with the proxy, and refused without one (nothing is ever sent directly)
    monkeypatch.undo()
    s = get_settings()
    monkeypatch.setattr(s, "egress_proxy", "http://172.31.40.20:3128")
    real = ai_gateway._claude_client(API_KEY)
    assert isinstance(real, anthropic.Anthropic) and real.max_retries == 1
    real.close()
    monkeypatch.setattr(s, "egress_proxy", None)
    with pytest.raises(HTTPException) as refused:
        ai_gateway._claude_client(API_KEY)
    assert refused.value.status_code == 503 and "nothing was sent" in refused.value.detail


def test_names_and_internal_addresses_are_masked_and_put_back():
    m = review.Masker()
    m.user("CORP\\sara")
    m.user("NT AUTHORITY\\SYSTEM")
    m.host("PC-84.corp.example")
    text = m.text("sara signed in on pc-84 from 10.20.30.40 and 203.0.113.7; C:\\Users\\Sara\\x.ps1 ran as SYSTEM; "
                  "mail from j.doe@partner.example; CORP\\sara again on PC-84.corp.example, fe80::1 and 10.20.30.40")
    assert text == ("USER-1 signed in on HOST-1 from IP-1 and 203.0.113.7; C:\\Users\\USER-1\\x.ps1 ran as SYSTEM; "
                    "mail from EMAIL-1; USER-1 again on HOST-1, IP-2 and IP-1")
    assert m.real == {"USER-1": "CORP\\sara", "HOST-1": "PC-84.corp.example", "IP-1": "10.20.30.40",
                      "EMAIL-1": "j.doe@partner.example", "IP-2": "fe80::1"}
    data = m.walk({"about": "sara", "facts": [{"computer": "PC-84", "n": 3, "ok": True, "none": None}]})
    assert data == {"about": "USER-1", "facts": [{"computer": "HOST-1", "n": 3, "ok": True, "none": None}]}
    back = review.restore({"summary": "USER-1 on HOST-1 (IP-1), USER-9 unknown", "steps": ["Ask USER-1"]}, m.real)
    assert back == {"summary": "CORP\\sara on PC-84.corp.example (10.20.30.40), USER-9 unknown",
                    "steps": ["Ask CORP\\sara"]}
    assert review.parse(json.dumps(ANSWER))["lane"] == "fast"
    assert review.parse(json.dumps({**ANSWER, "lane": "urgent"})) is None and review.parse("no json") is None


def test_both_cards_are_off_until_switched_on_with_the_clients_agreement(client, login_as, db, monkeypatch):
    monkeypatch.setattr(integrations_router, "write_kv", lambda path, values, merge=True: sorted(values))
    login_as(["platform_admin"])
    cards = {c["name"]: c for c in client.get("/api/v1/integrations").json()["integrations"]}
    assert cards["claude"]["enabled"] is False and cards["claude_review"]["enabled"] is False
    assert cards["claude"]["category"] == "AI review"
    assert cards["claude"]["egress"] == [{"host": "api.anthropic.com", "status": "pending"}]
    cid = first_customer(db)
    assert review.state(db, cid)["why"] == "Claude review is switched off for this client."

    url = "/api/v1/integrations/claude_review"
    assert client.put(f"{url}/enabled", headers=H, json={"enabled": True}).status_code == 409    # no agreement yet
    r = client.put(f"{url}/settings", headers=H, json={"values": {"agreement": AGREEMENT}})
    assert r.status_code == 200 and r.json()["enabled"] is False            # saving does not switch it on
    r = client.put(f"{url}/enabled", headers=H, json={"enabled": True})
    assert r.status_code == 200 and r.json()["enabled"] is True
    log = db.query(AuditLog).filter(AuditLog.action == "integration.enable",
                                    AuditLog.object_id == "claude_review").one()
    assert log.details == {"agreement": AGREEMENT, "mask": 1, "daily_cap": 20}
    db.expire_all()
    assert review.state(db, cid)["why"] == "The Claude API integration is switched off."

    r = client.put("/api/v1/integrations/claude/credentials", headers=H, json={"values": {"api_key": API_KEY}})
    assert r.status_code == 200 and API_KEY not in r.text and r.json()["enabled"] is False
    r = client.put("/api/v1/integrations/claude/enabled", headers=H, json={"enabled": True})
    assert r.status_code == 200 and r.json()["egress"] == [{"host": "api.anthropic.com", "status": "approved"}]
    db.expire_all()
    st = review.state(db, cid)
    assert st["on"] is True and st["mask"] is True and st["cap"] == 20 and st["used"] == 0

    db.get(EgressHost, "api.anthropic.com").status = "rejected"            # revoked under Internet access
    db.commit()
    assert "was refused" in review.state(db, cid)["why"]


def test_the_worker_reviews_alert_incidents_masked_and_records_where_it_disagrees(db, claude):
    fake, _ = claude
    inc = _in_lane(db, _case(db))
    quiet = _in_lane(db, _incident(db, [_alert(db, 30, "Something small")], title="Queue case"), "queue", 30)
    db.query(Alert).update({"src_ip": "203.0.113.9"})                       # the address the events came from
    db.commit()
    card = integrations.BY_NAME["claude_review"]
    assert integrations.status(db, card) == {"last_success": None, "last_attempt": None, "last_error": None}
    assert _round(db) is None and fake.calls == []                          # off: nothing is sent
    _switch_on(db)
    assert _round(db) == f"review of incident {inc.id}: suspicious, fast (disagrees)"
    assert _round(db) is None and len(fake.calls) == 1                      # reviewed; the Queue lane is never sent

    row = db.query(AiRequest).filter(AiRequest.purpose == review.PURPOSE).one()
    assert row.provider == "claude" and row.status == "ok" and row.model == "claude-opus-5-5"
    assert row.trigger == "auto" and (row.prompt_tokens, row.completion_tokens) == (2100, 380)
    sent = fake.calls[0]["messages"][0]["content"]
    assert sent == row.prompt and fake.calls[0]["system"] == review.SYSTEM  # the audit trail holds what was sent
    assert "HOST-1" in sent and "USER-1" in sent and "<incident_data>" in sent
    assert "PC-84" not in sent and "sara" not in sent.lower() and "Queue case" not in sent
    assert "powershell.exe" in sent.lower() and '"lane": "alert"' in sent   # the evidence and the engine's lane
    assert '"from_address": "203.0.113.9"' in sent                          # a public address is sent as it is
    assert integrations.status(db, card)["last_success"] == NOW             # the client's card: the last review

    db.refresh(inc)
    assert inc.review_lane == "fast" and inc.review_agrees is False and inc.review_note is None
    assert inc.lane == "alert" and inc.status == "new"                      # advisory: nothing else changed
    assert inc.review["summary"].startswith("CORP") and "PC-84" in inc.review["summary"]   # names put back
    step = inc.review["next_steps"][0]
    assert step.startswith("Decode the command line that CORP") and step.endswith("sara ran.")
    assert inc.review["masked"] is True and inc.review["engine_lane"] == "alert" and inc.review["engine_score"] == 61
    assert inc.review["model"] == "claude-opus-5-5" and inc.review["request_id"] == row.id
    note = db.query(IncidentNote).filter(IncidentNote.incident_id == inc.id).one()
    assert note.text.startswith("Claude review: suspicious, would put it in Fast path; the score engine chose Alert.")
    asked = db.query(AuditLog).filter(AuditLog.action == "ai.request").one()
    assert asked.details["provider"] == "claude" and asked.details["masked"] is True
    assert asked.details["placeholders"] >= 2 and asked.details["lane"] == "alert"
    assert db.query(AuditLog).filter(AuditLog.action == "incident.review_disagrees").one().details == {
        "engine_lane": "alert", "review_lane": "fast", "verdict": "suspicious", "ai_request_id": row.id}
    db.refresh(quiet)
    assert quiet.review is None and quiet.review_at is None

    inc.lane = "fast"                                                       # the engine moved it: reviewed again
    db.commit()
    assert _round(db) is None                                               # not within the hour
    assert _round(db, NOW + timedelta(hours=2)) == f"review of incident {inc.id}: suspicious, fast"
    db.refresh(inc)
    assert inc.review_agrees is True and db.query(AuditLog).filter(
        AuditLog.action == "incident.review_disagrees").count() == 1


def test_no_review_is_said_on_the_incident_and_nothing_is_sent_over_the_daily_number(db, claude):
    fake, _ = claude
    _switch_on(db, mask=0, cap=1)
    first, second = _in_lane(db, _case(db), "fast", 90), _in_lane(db, _case(db))
    fake.error = _error(anthropic.APIConnectionError)
    out = _round(db)
    assert out.startswith(f"review of incident {first.id}: failed (Claude is not reachable through the proxy")
    row = db.query(AiRequest).filter(AiRequest.purpose == review.PURPOSE).one()
    assert row.status == "error" and row.provider == "claude" and "not reachable" in row.error
    assert "PC-84" in row.prompt and "HOST-1" not in row.prompt             # this client switched masking off
    db.refresh(first)
    assert first.review is None and first.review_lane is None
    assert first.review_note.startswith("No Claude review: Claude is not reachable through the proxy")
    assert first.review_note.endswith(review.LOCAL_STANDS)

    fake.error = None                                                       # the one request of the day is used
    out = _round(db, NOW + timedelta(hours=2))
    assert "not sent (The daily number of reviews for this client (1) is reached.)" in out
    assert len(fake.calls) == 1 and db.query(AiRequest).filter(AiRequest.purpose == review.PURPOSE).count() == 1
    assert db.query(Incident).filter(Incident.review_note.like("%daily number%")).count() == 1
    db.refresh(second)
    assert second.review is None


def test_an_analyst_asks_for_a_review_and_sees_the_figures(client, login_as, db, claude):
    fake, _ = claude
    _switch_on(db)
    inc = _in_lane(db, _case(db))
    quiet = _in_lane(db, _incident(db, [_alert(db, 30, "Something small")], title="Queue case"), "queue", 30)
    login_as(["customer_viewer"])
    state = client.get(f"/api/v1/incidents/{inc.id}").json()["review_state"]
    assert state["on"] is True and state["eligible"] is True and state["running"] is False and state["used"] == 0
    assert client.post(f"/api/v1/incidents/{inc.id}/review", headers=H).status_code == 403
    client.post("/api/v1/auth/logout", headers=H)

    login_as(["soc_analyst"], username="reviewer")
    r = client.post(f"/api/v1/incidents/{quiet.id}/review", headers=H)
    assert r.status_code == 409 and "Alert and Fast path lanes" in r.text and fake.calls == []
    detail = client.get(f"/api/v1/incidents/{quiet.id}").json()["review_state"]
    assert detail["eligible"] is False and "Alert and Fast path lanes" in detail["why"]
    assert client.post(f"/api/v1/incidents/{inc.id}/review", headers=H).status_code == 202
    body = client.get(f"/api/v1/incidents/{inc.id}").json()
    assert body["incident"]["review"]["verdict"] == "suspicious" and body["incident"]["review_agrees"] is False
    assert body["incident"]["review_lane"] == "fast" and body["review_state"]["used"] == 1
    row = db.query(AiRequest).filter(AiRequest.purpose == review.PURPOSE).one()
    assert row.username == "reviewer" and row.trigger == "user" and row.provider == "claude"
    figures = client.get("/api/v1/incidents/lanes").json()["review"]
    assert (figures["reviewed"], figures["agreed"], figures["disagreed"], figures["days"]) == (1, 0, 1, 30)
    assert figures["on"] is True and figures["used"] == 1 and figures["cap"] == 20
