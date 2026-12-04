import pyotp

from cybersentinel.models import AuditLog, User

from .conftest import H, make_user


def _create(client, **kw):
    body = {"username": "newbie", "display_name": "New Bie", "org": "provider", "roles": ["soc_analyst"]}
    body.update(kw)
    return client.post("/api/v1/admin/users", json=body, headers=H)


def test_platform_admin_creates_user_with_temp_password(client, login_as, db):
    login_as(["platform_admin"])
    r = _create(client)
    assert r.status_code == 201, r.text
    out = r.json()
    assert len(out["temporary_password"]) == 20
    assert out["user"]["must_change_password"] is True and out["user"]["mfa_enrolled"] is False
    row = db.query(AuditLog).filter(AuditLog.action == "user.create").one()
    # The temporary password never reaches the audit log.
    assert out["temporary_password"] not in str(row.details)


def test_roles_must_match_org(client, login_as):
    login_as(["platform_admin"])
    assert _create(client, org="customer", roles=["soc_lead"]).status_code == 400
    assert _create(client, roles=["no_such_role"]).status_code == 400


def test_customer_admin_limited_to_customer_users(client, login_as, db):
    make_user(db, "provstaff", ["soc_analyst"])
    login_as(["customer_admin"])
    assert _create(client).status_code == 403
    r = _create(client, username="custuser", org="customer", roles=["customer_viewer"])
    assert r.status_code == 201
    names = [u["username"] for u in client.get("/api/v1/admin/users").json()]
    assert "provstaff" not in names and "custuser" in names
    prov = db.query(User).filter_by(username="provstaff").one()
    assert client.patch(f"/api/v1/admin/users/{prov.id}", json={"disabled": True}, headers=H).status_code == 403
    roles = {r["code"] for r in client.get("/api/v1/admin/roles").json()}
    assert roles == {"customer_admin", "customer_analyst", "customer_viewer"}


def test_change_roles_and_disable_revokes_sessions(client, login_as, db):
    from fastapi.testclient import TestClient

    from cybersentinel.main import create_app

    from .conftest import sign_in

    secret = pyotp.random_base32()
    target = make_user(db, "target", ["soc_analyst"], totp=secret)
    with TestClient(create_app()) as other:
        sign_in(other, "target", secret)
        assert other.get("/api/v1/dashboard/health").status_code == 200

        login_as(["platform_admin"])
        r = client.patch(f"/api/v1/admin/users/{target.id}", json={"roles": ["soc_lead"]}, headers=H)
        assert r.status_code == 200 and r.json()["roles"] == ["soc_lead"]
        assert other.get("/api/v1/dashboard/health").status_code == 401

        r = client.patch(f"/api/v1/admin/users/{target.id}", json={"disabled": True}, headers=H)
        assert r.json()["disabled"] is True


def test_admin_cannot_disable_or_demote_self(client, login_as, db):
    me = login_as(["platform_admin"])
    assert client.patch(f"/api/v1/admin/users/{me.id}", json={"disabled": True}, headers=H).status_code == 400
    assert client.patch(f"/api/v1/admin/users/{me.id}", json={"roles": ["soc_lead"]}, headers=H).status_code == 400
    other = make_user(db, "admin2", ["platform_admin"])
    assert client.patch(f"/api/v1/admin/users/{other.id}", json={"roles": ["soc_lead"]}, headers=H).status_code == 200


def test_reset_password_and_mfa(client, login_as, db):
    secret = pyotp.random_base32()
    target = make_user(db, "forgetful", ["soc_analyst"], totp=secret)
    login_as(["platform_admin"])
    r = client.post(f"/api/v1/admin/users/{target.id}/reset-password", headers=H)
    assert r.status_code == 200 and len(r.json()["temporary_password"]) == 20
    assert client.post(f"/api/v1/admin/users/{target.id}/reset-mfa", headers=H).status_code == 204
    db.expire_all()
    t = db.get(User, target.id)
    assert t.must_change_password and not t.totp_confirmed and t.totp_secret_enc is None


def test_cli_grant_role(db):
    from cybersentinel.cli import grant_role
    u = make_user(db, "boss", ["platform_admin"])
    assert grant_role("boss", "soc_lead") == 0
    assert grant_role("boss", "customer_viewer") == 1
    db.expire_all()
    assert db.get(User, u.id).role_codes == ["platform_admin", "soc_lead"]
    assert db.query(AuditLog).filter(AuditLog.action == "user.update").count() == 1
