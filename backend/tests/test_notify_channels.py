# ruff: noqa: E501
"""WhatsApp and email notification channels: what is stored where, what is sent, the test message, and that each
customer's channel gets its own incidents only."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import egress, feeds, notify, providers, sources, vault
from cybersentinel.db import set_scope
from cybersentinel.models import AuditLog, EgressHost, Incident, Integration, Notification
from cybersentinel.routers import integrations as router

from .conftest import first_customer, make_customer

H = {"X-CS-Request": "1"}
API = "https://graph.facebook.com/v21.0/123456789012345/messages"
TOKEN = "EAAGtesttoken0123456789"
TENANT, CLIENT = "0a1b2c3d-1111-2222-3333-444455556666", "9f8e7d6c-aaaa-bbbb-cccc-ddddeeeeffff"
UNSEALED = {"sealed": False, "t": 3, "progress": 0}


@pytest.fixture
def kv(monkeypatch):
    store: dict = {}

    def write(path, values, merge=True):
        store.setdefault(path, {}).update(values)
        return sorted(store[path])
    monkeypatch.setattr(router, "write_kv", write)
    monkeypatch.setattr(vault, "read_kv", lambda path: store[path])
    monkeypatch.setattr(sources, "_creds_cache", {})
    return store


def _incident(db, severity="critical", title="Ransomware on web01", minutes_ago=0):
    t = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    inc = Incident(title=title, severity=severity, status="new", rule="high_level", dedup_key=f"k{title}{severity}",
                   summary="", agent_name="web01", src_ip=None, mitre_ids=[], alert_count=2, first_seen=t,
                   last_seen=datetime.now(UTC), created_at=t, updated_at=t)
    db.add(inc)
    db.commit()
    return inc


def _whatsapp(client, **values):
    return client.post("/api/v1/integrations", headers=H, json={
        "template": "whatsapp", "label": "On-call phones", "credentials": {"access_token": TOKEN},
        "values": {"api_url": API, "recipients": "+971 50 123 4567, 971509876543", **values}})


def _email(client, **values):
    return client.post("/api/v1/integrations", headers=H, json={
        "template": "email", "label": "SOC mailbox", "credentials": {"client_secret": "s3cret-Value"},
        "values": {"tenant_id": TENANT, "client_id": CLIENT, "sender": "SOC-Alerts@Example.com",
                   "recipients": "ciso@example.com, it@example.com", **values}})


def test_whatsapp_channel_sends_incidents_to_every_number(client, login_as, db, kv, monkeypatch):
    sent: list[dict] = []
    monkeypatch.setattr(notify, "post_whatsapp", lambda url, token, payload: sent.append({"url": url, "token": token, "payload": payload}))
    login_as(["platform_admin"])
    for bad in ({"recipients": "12345"}, {"recipients": "971501234567,abc"}, {"api_url": "http://graph.facebook.com/x"},
                {"template_name": "Has Spaces"}, {"recipients": ",".join(f"97150000000{n}" for n in range(6))}):
        assert _whatsapp(client, **bad).status_code == 400, bad
    r = _whatsapp(client)
    assert r.status_code == 201, r.text
    card = r.json()
    assert card["name"] == "whatsapp-1" and card["category"] == "Notifications" and card["secrets_set"] == ["access_token"]
    assert card["settings"]["recipients"] == "971501234567, 971509876543"         # one tidy form
    assert card["egress"] == [{"host": "graph.facebook.com", "status": "approved"}]     # approved with the save
    egress.main(["decide", "graph.facebook.com", "rejected", "root"])
    assert TOKEN not in r.text and kv["connectors/whatsapp-1"] == {"access_token": TOKEN}
    assert TOKEN not in str([a.details for a in db.query(AuditLog).all()])

    inc = _incident(db, title="New [link](https://evil.example) *ransomware*")
    db.expire_all()
    assert notify.run(db)["sent"] == 0 and sent == []        # nothing while the API link's host is revoked
    egress.main(["decide", "graph.facebook.com", "approved", "root"])
    db.expire_all()
    assert notify.run(db) == {"escalated": 0, "queued": 1, "sent": 1}
    assert [s["payload"]["to"] for s in sent] == ["971501234567", "971509876543"]
    assert all(s["url"] == API and s["token"] == TOKEN for s in sent)
    p = sent[0]["payload"]
    assert p["messaging_product"] == "whatsapp" and p["type"] == "text"
    body = p["text"]["body"]
    assert body.startswith(f"CRITICAL incident #{inc.id}\n") and "Asset: web01" in body and "Severity: critical" in body
    assert "](https" not in body and "*ransomware*" not in body          # no markup or links from the incident title
    sent.clear()
    db.expire_all()
    assert notify.run(db)["sent"] == 0 and sent == []        # each message once

    # with an approved template: one variable, on one line; minimal content leaves the title and asset out
    client.put("/api/v1/integrations/whatsapp-1/settings", headers=H,
               json={"values": {"template_name": "soc_alert", "template_language": "en_US", "content": "minimal"}})
    other = _incident(db, "high", title="Second thing")
    db.expire_all()
    notify.run(db)
    t = sent[0]["payload"]
    assert t["type"] == "template" and t["template"]["name"] == "soc_alert" and t["template"]["language"] == {"code": "en_US"}
    one = t["template"]["components"][0]["parameters"][0]["text"]
    assert one.startswith(f"HIGH incident #{other.id} | Severity: high") and "\n" not in one and "Second thing" not in one


def test_whatsapp_test_message_and_numbers_that_fail(client, login_as, db, kv, monkeypatch):
    login_as(["platform_admin"])
    _whatsapp(client)
    egress.main(["decide", "graph.facebook.com", "approved", "root"])
    sent: list[str] = []

    def post(url, token, payload):
        if payload["to"].endswith("6543"):
            raise providers.ServiceError("WhatsApp answered 400: Recipient phone number not in allowed list")
        sent.append(payload["to"])
    monkeypatch.setattr(notify, "post_whatsapp", post)
    db.expire_all()
    sources.answer_tests(db)
    db.expire_all()
    result = db.get(Integration, "whatsapp-1").test_result
    assert result["ok"] is True and sent == ["971501234567"]
    assert "number ending 6543" in result["message"] and "not in allowed list" in result["message"]

    inc = _incident(db)                                       # one number reached: sent, with a note on the message
    db.expire_all()
    assert notify.run(db)["sent"] == 1
    n = db.query(Notification).filter(Notification.incident_id == inc.id).one()
    assert n.status == "sent" and "number ending 6543" in n.error

    def refuse(url, token, payload):
        raise providers.ServiceError("WhatsApp refused the access token (401): store a new token")
    monkeypatch.setattr(notify, "post_whatsapp", refuse)
    late = _incident(db, title="Another")
    db.expire_all()
    assert notify.run(db)["sent"] == 0                        # no number reached: kept and retried
    n = db.query(Notification).filter(Notification.incident_id == late.id).one()
    assert n.status == "pending" and n.attempts == 1 and "refused the access token" in n.error and TOKEN not in n.error


def test_whatsapp_api_errors_never_show_the_token(monkeypatch):
    answer = {"error": {"message": f"Error validating access token {TOKEN}: session expired", "code": 190}}
    monkeypatch.setattr(providers, "http", lambda *a, **k: (401, json.dumps(answer).encode()))
    with pytest.raises(providers.ServiceError) as e:
        notify.post_whatsapp(API, TOKEN, {"to": "971501234567"})
    assert "refused the access token (401)" in str(e.value) and "session expired" in str(e.value)
    assert TOKEN not in str(e.value)


def test_email_channel_sends_through_the_mailbox(client, login_as, db, kv, monkeypatch):
    calls: list[dict] = []

    def http(method, url, headers=None, body=None, max_bytes=0):
        calls.append({"url": url, "headers": headers or {}, "body": body})
        if "/oauth2/v2.0/token" in url:
            return 200, json.dumps({"access_token": "graph-token", "expires_in": 3600}).encode()
        return 202, b""
    monkeypatch.setattr(providers, "http", http)
    monkeypatch.setattr(notify, "_mail_tokens", {})
    login_as(["platform_admin"])
    for bad in ({"tenant_id": "not-a-guid"}, {"sender": "nobody"}, {"recipients": "ciso@example.com, not an address"}):
        assert _email(client, **bad).status_code == 400, bad
    r = _email(client)
    assert r.status_code == 201, r.text
    card = r.json()
    assert card["name"] == "email-1" and card["secrets_set"] == ["client_secret"]
    assert card["settings"]["sender"] == "soc-alerts@example.com"
    assert {e["host"] for e in card["egress"]} == {"login.microsoftonline.com", "graph.microsoft.com"}
    assert "s3cret-Value" not in r.text and kv["connectors/email-1"] == {"client_secret": "s3cret-Value"}
    for host in ("login.microsoftonline.com", "graph.microsoft.com"):
        egress.main(["decide", host, "approved", "root"])

    db.expire_all()
    sources.answer_tests(db)
    db.expire_all()
    result = db.get(Integration, "email-1").test_result
    assert result["ok"] is True and result["message"] == "test message sent to 2 addresses from soc-alerts@example.com"

    calls.clear()
    inc = _incident(db, "high", title="Password spraying against VPN")
    db.expire_all()
    assert notify.run(db) == {"escalated": 0, "queued": 1, "sent": 1}
    assert len(calls) == 1                                    # the sign-in from the test is reused
    mail = calls[0]
    assert mail["url"] == "https://graph.microsoft.com/v1.0/users/soc-alerts%40example.com/sendMail"
    assert mail["headers"]["Authorization"] == "Bearer graph-token"
    doc = json.loads(mail["body"])
    msg = doc["message"]
    assert doc["saveToSentItems"] is False and msg["subject"] == f"[Cyber Sentinel] HIGH incident #{inc.id}"
    assert [x["emailAddress"]["address"] for x in msg["toRecipients"]] == ["ciso@example.com", "it@example.com"]
    assert msg["body"]["contentType"] == "Text" and "Password spraying against VPN" in msg["body"]["content"]
    assert "nothing can be done from this message" in msg["body"]["content"]

    def refused(method, url, headers=None, body=None, max_bytes=0):
        return 403, b"{}"
    monkeypatch.setattr(providers, "http", refused)
    late = _incident(db, "high", title="Another")
    db.expire_all()
    assert notify.run(db)["sent"] == 0
    n = db.query(Notification).filter(Notification.incident_id == late.id).one()
    assert n.status == "pending" and "Mail.Send" in n.error and "s3cret" not in n.error


def test_platform_problems_reach_whatsapp_and_email_as_text(client, login_as, db, kv, monkeypatch):
    got: dict[str, tuple] = {}
    monkeypatch.setattr(notify, "whatsapp", lambda creds, st, head, lines, link: got.__setitem__("whatsapp", (head, lines)))
    monkeypatch.setattr(notify, "email", lambda creds, st, head, lines, link: got.__setitem__("email", (head, lines)))
    login_as(["platform_admin"])
    _whatsapp(client)
    _email(client, content="minimal")
    for host in ("graph.facebook.com", "login.microsoftonline.com", "graph.microsoft.com"):
        egress.main(["decide", host, "approved", "root"])
    db.expire_all()
    new = [{"title": "Wazuh has sent nothing for 2 hours", "detail": "Last alert at 09:10 from siem-01", "severity": "high"}]
    assert notify.post_platform(db, new, []) is True
    assert got["whatsapp"] == ("Cyber Sentinel platform", ["Problem: Wazuh has sent nothing for 2 hours",
                                                           "Last alert at 09:10 from siem-01"])
    assert got["email"] == ("Cyber Sentinel platform", ["Problem: Wazuh has sent nothing for 2 hours"])   # minimal: no details


def test_each_customers_whatsapp_channel_gets_its_own_incidents_only(db, monkeypatch):
    a, b = first_customer(db), make_customer(db)
    for cid, number, site in ((a, "971501111111", "alphasite"), (b, "971502222222", "betasite")):
        set_scope(db, cid)
        db.add(Integration(name="whatsapp-1", template="whatsapp", enabled=True, secret_fields=["access_token"],
                           settings={"api_url": API, "recipients": number},
                           created_at=datetime.now(UTC) - timedelta(hours=1)))
        db.commit()
        db.expunge_all()
        _incident(db, title=f"Ransomware at {site}")
        db.expunge_all()
    set_scope(db, None)
    db.add(EgressHost(host="graph.facebook.com", status="approved", requested_by="test"))
    db.commit()
    monkeypatch.setattr(sources, "_creds_cache", {})
    monkeypatch.setattr(vault, "read_kv", lambda path: {"access_token": f"token-of-{path}"})
    monkeypatch.setattr(vault, "_call", lambda *_a, **_k: UNSEALED)
    sent: list[tuple] = []
    monkeypatch.setattr(notify, "post_whatsapp", lambda url, token, payload: sent.append((payload["to"], token, payload["text"]["body"])))

    feeds._minute_round()
    assert {(to, token) for to, token, _ in sent} == {
        ("971501111111", "token-of-connectors/whatsapp-1"),
        ("971502222222", f"token-of-customers/{b}/connectors/whatsapp-1")}
    for to, _, body in sent:
        mine, other = ("alphasite", "betasite") if to == "971501111111" else ("betasite", "alphasite")
        assert mine in body and other not in body
