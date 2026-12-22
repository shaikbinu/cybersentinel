import time
from datetime import UTC, datetime, timedelta

import pyotp

from cybersentinel.models import AuditLog, ResponseAction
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
