import json
import time
from datetime import UTC, datetime, timedelta

import pyotp
import pytest

from cybersentinel import response
from cybersentinel.models import AuditLog, Endpoint, Integration, ResponseAction
from cybersentinel.security import decrypt_totp_secret

from .conftest import H, make_user

URL = "/api/v1/response"
WHY = "Ransomware note found on this computer by the user"


def _fresh_code(db, user) -> str:
    """A code for the next 30 seconds: the one used to sign in cannot be used again."""
    db.refresh(user)
    return pyotp.TOTP(decrypt_totp_secret(user.totp_secret_enc, str(user.id))).at(int(time.time()) + 30)


def _ask(client, action="isolate_endpoint", target="PC-FINANCE-01", reason=WHY, **more):
    return client.post(URL, headers=H, json={"action": action, "target": target, "reason": reason, **more})


def _actions(db) -> list[tuple[str, str]]:
    db.expire_all()
    return [(a.action, a.outcome) for a in db.query(AuditLog).filter(AuditLog.action.like("response.%"))
            .order_by(AuditLog.id)]


def test_request_approval_by_a_second_person_then_done_and_undone(client, login_as, db):
    login_as(["soc_analyst"], username="ana")
    r = _ask(client)
    assert r.status_code == 200, r.text
    page = r.json()
    assert page["automatic"] is False and page["can_request"] and not page["can_approve"]
    row = page["rows"][0]
    assert (row["status"], row["requested_by"], row["system"], row["target"]) == (
        "pending", "ana", "SentinelOne", "PC-FINANCE-01")
    assert not row["can_approve"] and row["why_not"] == "Your role cannot approve response actions"
    assert "Reconnect to network" in row["undo"] and row["can_cancel"]
    rid = row["id"]
    assert client.post(f"{URL}/{rid}/approve", headers=H, json={"code": "123456"}).status_code == 403
    assert _ask(client, target="pc-finance-01").status_code == 409            # the same request is still open
    assert _ask(client, action="reboot_everything").status_code == 400
    assert _ask(client, action="block_address", target="not-an-address").status_code == 400
    assert _ask(client, action="block_address", target="127.0.0.1").status_code == 400
    assert _ask(client, action="disable_account", target="j smith; drop").status_code == 400
    assert _ask(client, target="PC-2", reason="short").status_code == 422
    assert _ask(client, target="PC-2", incident_id=999).status_code == 400
    assert db.query(ResponseAction).count() == 1

    lead = login_as(["soc_lead"], username="lead")
    row = client.get(URL).json()["rows"][0]
    assert row["can_approve"] and row["why_not"] is None
    assert client.post(f"{URL}/{rid}/done", headers=H, json={"note": "isolated already"}).status_code == 409
    assert client.post(f"{URL}/{rid}/approve", headers=H, json={"code": "000000"}).status_code == 401
    r = client.post(f"{URL}/{rid}/approve", headers=H, json={"code": _fresh_code(db, lead), "note": "agreed"})
    assert r.status_code == 200, r.text
    row = r.json()["rows"][0]
    assert (row["status"], row["decided_by"], row["self_approved"], row["decision_note"]) == (
        "approved", "lead", False, "agreed")
    assert client.post(f"{URL}/{rid}/approve", headers=H, json={"code": "123456"}).status_code == 409
    assert client.post(f"{URL}/{rid}/undone", headers=H, json={"note": "reconnected"}).status_code == 409
    assert client.post(f"{URL}/{rid}/done", headers=H, json={"note": ""}).status_code == 422
    r = client.post(f"{URL}/{rid}/done", headers=H, json={"note": "Disconnected in the SentinelOne console"})
    assert r.status_code == 200 and r.json()["rows"][0]["status"] == "done"
    assert r.json()["rows"][0]["done_by"] == "lead"
    r = client.post(f"{URL}/{rid}/undone", headers=H, json={"note": "Cleaned and reconnected"})
    assert r.status_code == 200 and r.json()["rows"][0]["status"] == "undone"
    assert _actions(db) == [("response.requested", "success"), ("response.approve", "failure"),
                            ("response.approved", "success"), ("response.done", "success"),
                            ("response.undone", "success")]
    approved = db.query(AuditLog).filter(AuditLog.action == "response.approved").one()
    assert approved.actor == "lead" and approved.object_id == str(rid)
    assert approved.details["mfa"] is True and approved.details["carried_out"] == "by hand"
    assert approved.details["requested_by"] == "ana" and approved.details["target"] == "PC-FINANCE-01"


def test_own_request_needs_another_approver_when_there_is_one(client, login_as, db):
    lead = login_as(["soc_lead"], username="lead_a")
    r = _ask(client, action="block_address", target=" 2001:DB8::7 ")
    assert r.status_code == 200, r.text
    page = r.json()
    row = page["rows"][0]
    assert page["approvers"] == 1 and row["target"] == "2001:db8::7" and row["can_approve"]   # the only approver
    r = client.post(f"{URL}/{row['id']}/approve", headers=H, json={"code": _fresh_code(db, lead)})
    assert r.status_code == 200, r.text
    assert r.json()["rows"][0]["self_approved"] is True
    assert db.query(AuditLog).filter(AuditLog.action == "response.approved").one().details["self_approved"] is True

    make_user(db, "lead_b", ["soc_lead"])                                     # now somebody else can approve
    r = _ask(client, action="disable_account", target="CORP\\jsmith")
    assert r.status_code == 200, r.text
    page = r.json()
    row = page["rows"][0]
    assert page["approvers"] == 2 and not row["can_approve"]
    assert row["why_not"] == "Another person must approve an action you requested"
    assert client.post(f"{URL}/{row['id']}/approve", headers=H, json={"code": "123456"}).status_code == 409
    assert _actions(db)[-1] == ("response.approve", "denied")
    r = client.post(f"{URL}/{row['id']}/cancel", headers=H, json={"note": "account already disabled"})
    assert r.status_code == 200 and r.json()["rows"][0]["status"] == "cancelled"
    assert r.json()["rows"][0]["closed_by"] == "lead_a"
    assert client.post(f"{URL}/{row['id']}/cancel", headers=H, json={}).status_code == 409


def test_expiry_rejection_and_who_may_do_what(client, login_as, db):
    login_as(["soc_analyst"], username="ana")
    assert _ask(client).status_code == 200
    assert _ask(client, target="PC-HR-02").status_code == 200
    old = db.query(ResponseAction).filter(ResponseAction.target == "PC-FINANCE-01").one()
    old.expires_at = datetime.now(UTC) - timedelta(minutes=1)
    db.commit()
    rows = {r["target"]: r for r in client.get(URL).json()["rows"]}
    assert rows["PC-FINANCE-01"]["status"] == "expired" and rows["PC-HR-02"]["status"] == "pending"
    assert ("response.expired", "success") in _actions(db)
    assert _ask(client).status_code == 200                                    # an expired request can be asked again
    waiting = rows["PC-HR-02"]["id"]
    assert client.post(f"{URL}/{waiting}/reject", headers=H, json={"note": "not needed"}).status_code == 403

    login_as(["soc_analyst"], username="ben")
    assert client.post(f"{URL}/{waiting}/cancel", headers=H, json={}).status_code == 403   # not ben's request
    assert client.post(f"{URL}/9999/cancel", headers=H, json={}).status_code == 404

    login_as(["soc_lead"], username="lead")
    assert client.post(f"{URL}/{old.id}/approve", headers=H, json={"code": "123456"}).status_code == 409   # expired
    assert client.post(f"{URL}/{waiting}/reject", headers=H, json={}).status_code == 422
    r = client.post(f"{URL}/{waiting}/reject", headers=H, json={"note": "This is the HR test machine"})
    assert r.status_code == 200, r.text
    row = next(x for x in r.json()["rows"] if x["id"] == waiting)
    assert (row["status"], row["decided_by"]) == ("rejected", "lead")
    assert row["decision_note"] == "This is the HR test machine"

    login_as(["customer_viewer"], username="viewer")
    assert client.get(URL).status_code == 403
    assert _ask(client, target="PC-3").status_code == 403


# -- Isolation carried out by Cyber Sentinel through SentinelOne ------------------------------------------------------

BASE = "https://usea1-acme.sentinelone.net"
AGENT = "1111222233334444"


def _s1(db, isolation="on", name="PC-FINANCE-01", agent=AGENT):
    """SentinelOne set up with a response token, and one agent."""
    if db.get(Integration, "sentinelone") is None:
        db.add(Integration(name="sentinelone", enabled=True, secret_fields=["api_token", "response_token"],
                           settings={"console_url": BASE, "response_isolation": isolation}))
    now = datetime.now(UTC)
    db.add(Endpoint(source="sentinelone", external_id=agent, name=name, ip="172.16.40.9", os="Windows 11",
                    status="active", groups=[], last_seen=now, updated_at=now, details={}))
    db.commit()


def _row(db, rid) -> ResponseAction:
    db.expire_all()
    return db.get(ResponseAction, rid)


def test_approved_isolation_is_sent_to_sentinelone_and_reconnected(client, login_as, db):
    _s1(db)
    login_as(["soc_analyst"], username="ana")
    r = _ask(client, target="pc-finance-01")                                  # the name matches whatever the case
    assert r.status_code == 200, r.text
    page = r.json()
    row = page["rows"][0]
    assert page["automatic"] is True and row["auto"] is True and row["agent"]["name"] == "PC-FINANCE-01"
    rid = row["id"]
    sent = []

    def send(what, agent_id):
        sent.append((what, agent_id))
        return 1

    assert response.carry_out(db, send) == {"done": 0, "failed": 0} and sent == []   # not approved: nothing is sent
    lead = login_as(["soc_lead"], username="lead")
    r = client.post(f"{URL}/{rid}/approve", headers=H, json={"code": _fresh_code(db, lead)})
    assert r.status_code == 200, r.text
    row = r.json()["rows"][0]
    assert (row["status"], row["auto"], row["can_record"]) == ("approved", True, False)
    approved = db.query(AuditLog).filter(AuditLog.action == "response.approved").one()
    assert approved.details["carried_out"] == "by Cyber Sentinel through SentinelOne"
    assert approved.details["agent_id"] == AGENT
    assert client.post(f"{URL}/{rid}/done", headers=H, json={"note": "did it myself"}).status_code == 409

    assert response.carry_out(db, send) == {"done": 1, "failed": 0}
    assert sent == [("disconnect", AGENT)]
    row = _row(db, rid)
    assert (row.status, row.done_by, row.error) == ("done", "cybersentinel", None)
    assert response.carry_out(db, send) == {"done": 0, "failed": 0} and len(sent) == 1   # never sent twice

    row = client.get(URL).json()["rows"][0]
    assert row["can_reconnect"] and row["done_by"] == "cybersentinel"
    lead2 = login_as(["soc_lead"], username="lead2")
    assert client.post(f"{URL}/{rid}/reconnect", headers=H, json={"code": "000000"}).status_code == 401
    r = client.post(f"{URL}/{rid}/reconnect", headers=H, json={"code": _fresh_code(db, lead2), "note": "cleaned"})
    assert r.status_code == 200, r.text
    assert r.json()["rows"][0]["status"] == "undoing"
    assert response.carry_out(db, send) == {"done": 1, "failed": 0}
    assert sent[-1] == ("connect", AGENT)
    row = _row(db, rid)
    assert (row.status, row.undone_by, row.undone_note) == ("undone", "lead2", "cleaned")
    done = [a for a in _actions(db) if a[0] in ("response.disconnect", "response.connect",
                                                "response.reconnect_approved", "response.reconnect")]
    assert done == [("response.disconnect", "success"), ("response.reconnect", "failure"),
                    ("response.reconnect_approved", "success"), ("response.connect", "success")]
    assert db.query(AuditLog).filter(AuditLog.action == "response.disconnect").one().actor == "cybersentinel"


def test_failed_or_late_isolation_is_not_repeated_without_a_new_approval(client, login_as, db):
    _s1(db)
    lead_a = login_as(["soc_lead"], username="lead_a")
    rid = _ask(client).json()["rows"][0]["id"]
    assert client.post(f"{URL}/{rid}/approve", headers=H, json={"code": _fresh_code(db, lead_a)}).status_code == 200
    sent = []

    def refused(what, agent_id):
        sent.append(what)
        raise PermissionError("SentinelOne refused the response token (403)")

    assert response.carry_out(db, refused) == {"done": 0, "failed": 1}
    row = _row(db, rid)
    assert row.status == "failed" and "refused the response token" in row.error
    assert response.carry_out(db, refused) == {"done": 0, "failed": 0} and sent == ["disconnect"]   # no retry by itself
    assert ("response.disconnect", "failure") in _actions(db)

    lead_b = login_as(["soc_lead"], username="lead_b")
    row = client.get(URL).json()["rows"][0]
    assert (row["status"], row["can_retry"], row["can_record"], row["auto"]) == ("failed", True, True, True)
    r = client.post(f"{URL}/{rid}/retry", headers=H, json={"code": _fresh_code(db, lead_b)})
    assert r.status_code == 200, r.text
    assert (r.json()["rows"][0]["status"], r.json()["rows"][0]["decided_by"]) == ("approved", "lead_b")
    assert _actions(db)[-1] == ("response.retried", "success")

    late = _row(db, rid)                                  # the connector was down: the approval is 45 minutes old
    late.decided_at = datetime.now(UTC) - timedelta(minutes=45)
    db.commit()
    assert response.carry_out(db, lambda what, agent_id: sent.append(what) or 1) == {"done": 0, "failed": 1}
    row = _row(db, rid)
    assert row.status == "failed" and "30 minutes" in row.error and sent == ["disconnect"]   # nothing was sent

    r = client.post(f"{URL}/{rid}/done", headers=H, json={"note": "Disconnected in the SentinelOne console"})
    assert r.status_code == 200, r.text
    row = r.json()["rows"][0]
    assert (row["status"], row["auto"], row["done_by"], row["can_reconnect"]) == ("done", False, "lead_b", False)
    assert client.post(f"{URL}/{rid}/reconnect", headers=H, json={"code": "123456"}).status_code == 409


def test_isolation_stays_by_hand_when_it_cannot_be_exact(client, login_as, db):
    _s1(db, isolation="off")
    login_as(["soc_analyst"], username="ana")
    page = _ask(client).json()
    assert page["automatic"] is False and "switched off" in page["automatic_why"]
    assert page["rows"][0]["auto"] is False and "switched off" in page["rows"][0]["auto_why"]
    integ = db.get(Integration, "sentinelone")
    integ.settings = {**integ.settings, "response_isolation": "on"}
    db.commit()
    rows = {r["target"]: r for r in _ask(client, target="PC-UNKNOWN").json()["rows"]}
    assert rows["PC-FINANCE-01"]["auto"] is True
    assert rows["PC-UNKNOWN"]["auto"] is False and "no agent with this computer name" in rows["PC-UNKNOWN"]["auto_why"]
    _s1(db, name="pc-finance-01", agent="5555666677778888")                  # a second agent with the same name
    row = next(r for r in client.get(URL).json()["rows"] if r["target"] == "PC-FINANCE-01")
    assert row["auto"] is False and "2 SentinelOne agents share" in row["auto_why"]
    blocked = _ask(client, action="block_address", target="203.0.113.7").json()["rows"][0]
    assert blocked["auto"] is False and blocked["auto_why"] == ""             # always by hand
    integ = db.get(Integration, "sentinelone")
    integ.secret_fields = ["api_token"]
    db.commit()
    assert response.isolation_ready(db) == (False, "no response token is stored for SentinelOne")


def test_sentinelone_request_names_exactly_one_agent(db, monkeypatch):
    from cybersentinel.connectors import sentinelone as s1
    calls = []
    answer = [(200, b'{"data": {"affected": 1}}')]

    def fake_http(method, url, headers=None, body=None, max_bytes=0):
        calls.append((method, url, headers, json.loads(body)))
        return answer[0]

    monkeypatch.setattr(s1, "http", fake_http)
    assert s1.act(BASE, "rtok", "disconnect", AGENT) == 1
    assert calls == [("POST", f"{BASE}/web/api/v2.1/agents/actions/disconnect",
                      {"Authorization": "ApiToken rtok", "Content-Type": "application/json"},
                      {"filter": {"ids": [AGENT]}})]
    assert s1.act(BASE, "rtok", "connect", AGENT) == 1 and calls[1][1].endswith("/agents/actions/connect")
    for bad in ("", "1 OR 1", "a,b", None, "x" * 40):
        with pytest.raises(RuntimeError):
            s1.act(BASE, "rtok", "disconnect", bad)
    for what, token in (("uninstall", "rtok"), ("disconnect", "")):
        with pytest.raises(RuntimeError):
            s1.act(BASE, token, what, AGENT)
    assert len(calls) == 2                                                    # none of those was sent
    answer[0] = (403, b"{}")
    with pytest.raises(PermissionError):
        s1.act(BASE, "rtok", "disconnect", AGENT)
    answer[0] = (200, b'{"data": {}}')
    assert s1.act(BASE, "rtok", "disconnect", AGENT) == -1
    assert s1.respond(db, BASE, {"api_token": "reading-only"}) is None        # no response token: nothing is done


def test_switching_isolation_on_needs_a_fresh_code(client, login_as, db):
    admin = login_as(["platform_admin"], username="adm")
    url = "/api/v1/integrations/sentinelone/settings"
    assert client.put(url, headers=H, json={"values": {"response_isolation": "maybe"}}).status_code == 400
    assert client.put(url, headers=H, json={"values": {"response_isolation": "on"}}).status_code == 401
    r = client.put(url, headers=H, json={"values": {"response_isolation": "on"}, "code": _fresh_code(db, admin)})
    assert r.status_code == 200, r.text
    assert r.json()["settings"]["response_isolation"] == "on"
    changed = db.query(AuditLog).filter(AuditLog.action == "integration.response_isolation_changed",
                                        AuditLog.outcome == "success").one()
    assert changed.details["to"] == "on" and changed.details["mfa"] is True
    assert response.isolation_ready(db) == (False, "no response token is stored for SentinelOne")
