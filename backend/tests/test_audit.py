import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.exc import DBAPIError

from cybersentinel import audit
from cybersentinel.db import set_scope
from cybersentinel.models import AuditLog

from .conftest import ADMIN_TEST_URL, H


def test_chain_links_and_verifies(db):
    for i in range(5):
        audit.record(db, "test.event", actor="tester", ip="10.0.0.1", details={"i": i, "nested": {"b": 1, "a": 2}})
    db.commit()
    rows = db.query(AuditLog).order_by(AuditLog.id).all()
    assert rows[0].prev_hash == audit.GENESIS
    assert all(rows[i].prev_hash == rows[i - 1].hash for i in range(1, 5))
    assert audit.verify_chain(db) == {"ok": True, "checked": 5, "first_bad_id": None}


def test_update_and_delete_are_refused(db):
    audit.record(db, "test.event", actor="tester")
    db.commit()
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE audit.audit_log SET actor = 'mallory'"))
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("DELETE FROM audit.audit_log"))
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("TRUNCATE audit.audit_log"))
    db.rollback()


def test_tampering_is_detected(db):
    for i in range(3):
        audit.record(db, "test.event", actor="tester", details={"i": i})
    db.commit()
    # Simulate an attacker with superuser rights bypassing the trigger (the application's own role cannot).
    with pytest.raises(DBAPIError):
        db.execute(text("SET session_replication_role = replica"))
    db.rollback()
    eng = create_engine(ADMIN_TEST_URL)
    with eng.begin() as c:
        c.execute(text("SET session_replication_role = replica"))
        c.execute(text("UPDATE audit.audit_log SET details = '{\"i\": 99}' WHERE id = 2"))
    eng.dispose()
    assert audit.verify_chain(db) == {"ok": False, "checked": 1, "first_bad_id": 2}


def test_audit_api_paginates_and_filters(client, login_as, db):
    viewer = login_as(["customer_viewer"])
    set_scope(db, viewer.customer_id)   # a customer reads the events of their own organisation only
    for i in range(7):
        audit.record(db, "test.event", actor="tester", details={"i": i})
    db.commit()
    first = client.get("/api/v1/admin/audit", params={"limit": 4, "action": "test."}).json()
    assert len(first["items"]) == 4 and first["next_cursor"]
    second = client.get("/api/v1/admin/audit",
                        params={"limit": 4, "action": "test.", "cursor": first["next_cursor"]}).json()
    assert len(second["items"]) == 3 and second["next_cursor"] is None
    ids = [i["id"] for i in first["items"] + second["items"]]
    assert ids == sorted(ids, reverse=True)
    assert client.get("/api/v1/admin/audit/verify").json()["ok"] is True
    assert client.get("/api/v1/admin/audit", params={"cursor": "!!"}).status_code == 400
    assert H
