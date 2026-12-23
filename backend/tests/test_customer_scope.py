"""Multi-customer separation, the proof: with two customers in one database, a session that works for one of them
cannot read or change the other's rows. The application connects as an ordinary role here, as in production, so it
is the database's own row-level security that is tested, not a filter in the code."""

from datetime import UTC, datetime

import pytest
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError

from cybersentinel import audit
from cybersentinel.db import _sessionmaker, customer_scope, set_scope
from cybersentinel.models import AuditLog, Incident

from .conftest import H, first_customer, make_customer, make_user

USERS = "/api/v1/admin/users"
INCIDENTS = "/api/v1/incidents"


def _incident(db, title: str) -> int:
    now = datetime.now(UTC)
    inc = Incident(title=title, severity="high", rule="test", dedup_key=title, first_seen=now, last_seen=now)
    db.add(inc)
    db.commit()
    return inc.id


def _titles(db) -> set[str]:
    return set(db.execute(select(Incident.title)).scalars())


@pytest.fixture
def two(db):
    """Two customers with one incident each; returns (customer A, customer B, A's incident, B's incident)."""
    a, b = first_customer(db), make_customer(db)
    set_scope(db, a)
    ia = _incident(db, "for A")
    set_scope(db, b)
    ib = _incident(db, "for B")
    set_scope(db, None)
    return a, b, ia, ib


def test_a_row_takes_the_customer_of_the_session_that_wrote_it(db, two):
    a, b, ia, ib = two
    got = dict(db.execute(text("SELECT id, customer_id FROM events.incidents")).all())
    assert got == {ia: a, ib: b}


def test_a_scoped_session_sees_and_changes_only_its_own_customer(db, two):
    a, b, ia, ib = two
    assert _titles(db) == {"for A", "for B"}                    # no scope: the whole platform
    set_scope(db, a)
    assert _titles(db) == {"for A"}
    assert db.execute(select(Incident.id).where(Incident.id == ib)).first() is None
    assert db.execute(text("UPDATE events.incidents SET title = 'taken'")).rowcount == 1
    assert db.execute(text("DELETE FROM events.incidents WHERE id = :i"), {"i": ib}).rowcount == 0
    db.commit()
    assert _titles(db) == {"taken"}                             # the scope outlives the transaction
    set_scope(db, b)
    assert _titles(db) == {"for B"}
    set_scope(db, None)
    assert _titles(db) == {"taken", "for B"}


def test_a_scoped_session_cannot_hand_a_row_to_another_customer(db, two):
    a, b, ia, ib = two
    set_scope(db, a)
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE events.incidents SET customer_id = :b"), {"b": b})
    db.rollback()
    assert _titles(db) == {"for A"}
    set_scope(db, None)
    assert dict(db.execute(text("SELECT id, customer_id FROM events.incidents")).all()) == {ia: a, ib: b}


def test_sessions_opened_for_one_customer_are_scoped_and_leave_nothing_behind(two):
    with customer_scope(two[1]):
        with _sessionmaker()() as s:
            assert _titles(s) == {"for B"}
            s.commit()
            assert _titles(s) == {"for B"}
    for _ in range(3):   # the pooled connections go back clean
        with _sessionmaker()() as s:
            assert _titles(s) == {"for A", "for B"}


def test_every_session_of_a_request_and_of_its_background_work_is_scoped(db, two):
    """Some code opens its own database session during a request or after the response (AI questions, write-ups).
    Those sessions must work for the signed-in user's customer too."""
    import pyotp
    from fastapi import BackgroundTasks, Depends
    from fastapi.testclient import TestClient

    from cybersentinel.deps import active_user
    from cybersentinel.main import create_app

    from .conftest import sign_in

    seen: dict[str, set[str]] = {}

    def look(where: str) -> None:
        with _sessionmaker()() as s:
            seen[where] = _titles(s)

    app = create_app()

    @app.get("/api/v1/scope-probe")
    def probe(tasks: BackgroundTasks, p=Depends(active_user)):
        look("request")
        tasks.add_task(look, "background")
        return {}

    app.router.routes.insert(0, app.router.routes.pop())   # ahead of any catch-all route
    secret = pyotp.random_base32()
    make_user(db, "bee", ["customer_viewer"], totp=secret, customer_id=two[1])
    with TestClient(app) as c:
        sign_in(c, "bee", secret)
        assert c.get("/api/v1/scope-probe").status_code == 200
    assert seen == {"request": {"for B"}, "background": {"for B"}}
    look("afterwards")
    assert seen["afterwards"] == {"for A", "for B"}


def test_a_customer_user_reaches_only_their_own_incidents(client, login_as, two):
    a, b, ia, ib = two
    login_as(["customer_analyst"], customer_id=b)
    assert [i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()] == [ib]
    assert client.patch(f"{INCIDENTS}/{ia}", json={"status": "acknowledged"}, headers=H).status_code == 404
    assert client.patch(f"{INCIDENTS}/{ib}", json={"status": "acknowledged"}, headers=H).status_code == 200
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["customer_analyst"])                              # a user of the first customer
    assert [i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()] == [ia]


def test_provider_staff_see_every_customer_or_the_one_they_picked(db, client, login_as, two):
    a, b, ia, ib = two
    analyst = login_as(["soc_analyst"])
    assert {i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()} == {ia, ib}
    db.execute(text("UPDATE core.sessions SET scope_customer_id = :b WHERE user_id = :u"), {"b": b, "u": analyst.id})
    db.commit()
    assert [i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()] == [ib]


def test_the_audit_log_is_one_chain_and_each_customer_reads_only_its_own_part(db, client, login_as, two):
    a, b, _, _ = two
    for cid in (a, b, None, a):
        set_scope(db, cid)
        audit.record(db, "test.event", actor="tester", details={"for": cid})
        db.commit()
    set_scope(db, None)
    rows = db.execute(select(AuditLog).order_by(AuditLog.id)).scalars().all()
    assert len(rows) == 4 and all(rows[i].prev_hash == rows[i - 1].hash for i in range(1, 4))
    login_as(["customer_viewer"], customer_id=b)
    items = client.get("/api/v1/admin/audit", params={"action": "test."}).json()["items"]
    assert [i["details"] for i in items] == [{"for": b}]
    # the chain is checked as a whole, across customers and platform events
    assert client.get("/api/v1/admin/audit/verify").json()["ok"] is True
    assert audit.verify_chain(db)["ok"] is True


def test_a_customer_administrator_manages_only_their_own_organisation(db, client, login_as):
    b = make_customer(db)
    theirs = make_user(db, "theirs", ["customer_viewer"], customer_id=b)
    make_user(db, "ours", ["customer_viewer"])
    me = login_as(["customer_admin"])
    assert {u["username"] for u in client.get(USERS).json()} == {"ours", me.username}
    assert client.patch(f"{USERS}/{theirs.id}", json={"disabled": True}, headers=H).status_code == 404
    assert client.post(f"{USERS}/{theirs.id}/reset-password", headers=H).status_code == 404
    assert client.post(f"{USERS}/{theirs.id}/reset-mfa", headers=H).status_code == 404
    body = {"username": "newone", "display_name": "New One", "org": "customer", "roles": ["customer_viewer"]}
    assert client.post(USERS, json={**body, "customer_id": b}, headers=H).status_code == 403
    r = client.post(USERS, json=body, headers=H)
    assert r.status_code == 201 and r.json()["user"]["customer_id"] == me.customer_id == first_customer(db)


def test_a_platform_administrator_says_which_customer_a_new_user_belongs_to(db, client, login_as):
    b = make_customer(db)
    login_as(["platform_admin"])
    body = {"username": "newone", "display_name": "New One", "org": "customer", "roles": ["customer_viewer"]}
    assert client.post(USERS, json=body, headers=H).status_code == 400          # two customers: must choose
    assert client.post(USERS, json={**body, "customer_id": 999_999}, headers=H).status_code == 400
    r = client.post(USERS, json={**body, "customer_id": b}, headers=H)
    assert r.status_code == 201 and r.json()["user"]["customer_id"] == b
    staff = {"username": "staffer", "display_name": "Staff Er", "org": "provider", "roles": ["soc_analyst"]}
    assert client.post(USERS, json={**staff, "customer_id": b}, headers=H).status_code == 400
    r = client.post(USERS, json=staff, headers=H)
    assert r.status_code == 201 and r.json()["user"]["customer_id"] is None


def test_the_database_ties_a_customer_user_to_a_customer_and_provider_staff_to_none(db):
    make_user(db, "cust", ["customer_viewer"])
    make_user(db, "prov", ["soc_analyst"])
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE core.users SET customer_id = NULL WHERE username = 'cust'"))
    db.rollback()
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE core.users SET customer_id = :c WHERE username = 'prov'"), {"c": first_customer(db)})
    db.rollback()
