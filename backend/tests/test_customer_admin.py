"""Adding and renaming customers, and provider staff choosing the customer their session works for."""

from datetime import UTC, datetime

from sqlalchemy import text

from cybersentinel.db import set_scope
from cybersentinel.models import AuditLog, Incident

from .conftest import PASSWORD, H, first_customer, make_customer, make_user

CUSTOMERS = "/api/v1/admin/customers"
ME = "/api/v1/auth/me"
SCOPE = "/api/v1/auth/scope"
INCIDENTS = "/api/v1/incidents"


def _incident(db, customer_id: int, title: str) -> int:
    now = datetime.now(UTC)
    set_scope(db, customer_id)
    inc = Incident(title=title, severity="high", rule="test", dedup_key=title, first_seen=now, last_seen=now)
    db.add(inc)
    db.commit()
    set_scope(db, None)
    return inc.id


def test_a_platform_administrator_adds_and_renames_customers(db, client, login_as):
    make_user(db, "member", ["customer_viewer"])
    login_as(["platform_admin"])
    first = client.get(CUSTOMERS).json()
    assert [(c["slug"], c["users"], c["active"]) for c in first] == [("first", 1, True)]

    r = client.post(CUSTOMERS, json={"name": "  Northwind Clinics ", "slug": "northwind"}, headers=H)
    assert r.status_code == 201, r.text
    assert client.post(CUSTOMERS, json={"name": "Upper", "slug": "Upper"}, headers=H).status_code == 422
    new = r.json()
    assert (new["name"], new["slug"], new["users"]) == ("Northwind Clinics", "northwind", 0)
    assert client.post(CUSTOMERS, json={"name": "Again", "slug": "northwind"}, headers=H).status_code == 409
    assert client.post(CUSTOMERS, json={"name": "Bad", "slug": "no spaces"}, headers=H).status_code == 422
    assert client.post(CUSTOMERS, json={"name": "x", "slug": "tiny"}, headers=H).status_code == 422

    r = client.patch(f"{CUSTOMERS}/{first[0]['id']}", json={"name": "Contoso Hospital"}, headers=H)
    assert r.status_code == 200 and r.json()["name"] == "Contoso Hospital" and r.json()["users"] == 1
    assert client.patch(f"{CUSTOMERS}/999999", json={"name": "Nobody"}, headers=H).status_code == 404
    assert [c["name"] for c in client.get(CUSTOMERS).json()] == ["Contoso Hospital", "Northwind Clinics"]
    actions = [a.action for a in db.query(AuditLog).filter(AuditLog.action.like("customer.%")).order_by(AuditLog.id)]
    assert actions == ["customer.create", "customer.rename"]
    db.execute(text("UPDATE core.customers SET name = 'First customer' WHERE slug = 'first'"))
    db.commit()


def test_only_platform_settings_rights_manage_customers(client, login_as):
    login_as(["soc_lead"])
    assert client.get(CUSTOMERS).status_code == 403
    assert client.post(CUSTOMERS, json={"name": "Nope", "slug": "nope"}, headers=H).status_code == 403
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["customer_admin"])
    assert client.get(CUSTOMERS).status_code == 403
    assert client.patch(f"{CUSTOMERS}/1", json={"name": "Mine now"}, headers=H).status_code == 403


def test_provider_staff_choose_the_customer_their_session_works_for(db, client, login_as):
    a, b = first_customer(db), make_customer(db)
    ia, ib = _incident(db, a, "for A"), _incident(db, b, "for B")
    login_as(["soc_analyst"])
    me = client.get(ME).json()
    assert me["customer"] is None and {c["id"] for c in me["customers"]} == {a, b}
    assert {i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()} == {ia, ib}

    r = client.post(SCOPE, json={"customer_id": b}, headers=H)
    assert r.status_code == 200 and r.json()["customer"]["id"] == b
    assert client.get(ME).json()["customer"] == {"id": b, "name": "Second customer"}
    assert [i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()] == [ib]

    assert client.post(SCOPE, json={"customer_id": 999_999}, headers=H).status_code == 400
    assert [i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()] == [ib]   # unchanged
    r = client.post(SCOPE, json={"customer_id": None}, headers=H)
    assert r.status_code == 200 and r.json()["customer"] is None
    assert {i["id"] for i in client.get(INCIDENTS, params={"state": "all"}).json()} == {ia, ib}
    assert db.query(AuditLog).filter(AuditLog.action == "auth.scope").count() == 2


def test_a_customer_user_sees_their_own_organisation_and_cannot_switch(db, client, login_as):
    a, b = first_customer(db), make_customer(db)
    login_as(["customer_admin"], customer_id=b)
    me = client.get(ME).json()
    assert me["customer"] == {"id": b, "name": "Second customer"} and me["customers"] == [me["customer"]]
    assert client.post(SCOPE, json={"customer_id": a}, headers=H).status_code == 403
    assert client.post(SCOPE, json={"customer_id": None}, headers=H).status_code == 403
    assert client.get(ME).json()["customer"]["id"] == b


def test_nothing_about_customers_is_shown_before_sign_in_is_complete(db, client):
    make_user(db, "halfway", ["soc_analyst"], totp="JBSWY3DPEHPK3PXP")
    r = client.post("/api/v1/auth/login", json={"username": "halfway", "password": PASSWORD}, headers=H)
    assert r.status_code == 200 and r.json()["stage"] == "mfa"
    me = client.get(ME).json()
    assert me["stage"] == "mfa" and me["customers"] == [] and me["customer"] is None
    assert client.post(SCOPE, json={"customer_id": None}, headers=H).status_code == 403
