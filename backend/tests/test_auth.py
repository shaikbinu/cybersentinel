import pyotp

from cybersentinel.models import AuditLog, SessionRow

from .conftest import PASSWORD, H, code_for, make_user, sign_in


def test_health_is_public(client):
    r = client.get("/api/v1/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_first_sign_in_forces_mfa_enrolment_then_password_change(client, db):
    make_user(db, "newadmin", ["platform_admin"], must_change=True)
    r = client.post("/api/v1/auth/login", json={"username": "newadmin", "password": PASSWORD}, headers=H)
    assert r.json() == {"stage": "mfa_enroll"}

    # Nothing else is reachable before MFA.
    assert client.get("/api/v1/admin/users").status_code == 403
    me = client.get("/api/v1/auth/me").json()
    assert me["stage"] == "mfa_enroll" and me["permissions"] == []

    enrol = client.post("/api/v1/auth/mfa/enroll", headers=H).json()
    assert enrol["otpauth_uri"].startswith("otpauth://totp/")
    assert "Cyber%20Sentinel" in enrol["otpauth_uri"]
    r = client.post("/api/v1/auth/mfa/verify", json={"code": code_for(enrol["secret"])}, headers=H)
    assert r.json() == {"stage": "password_change"}
    assert client.get("/api/v1/admin/users").status_code == 403

    weak = client.post("/api/v1/auth/password", json={"current_password": PASSWORD, "new_password": "short"},
                       headers=H)
    assert weak.status_code == 400 and weak.json()["problems"]
    r = client.post("/api/v1/auth/password",
                    json={"current_password": PASSWORD, "new_password": "An0ther-Strong-Pass"}, headers=H)
    assert r.json() == {"stage": "active"}
    assert client.get("/api/v1/admin/users").status_code == 200


def test_wrong_password_is_generic_and_audited(client, db):
    make_user(db, "alice", ["soc_analyst"], totp=pyotp.random_base32())
    r1 = client.post("/api/v1/auth/login", json={"username": "alice", "password": "wrong"}, headers=H)
    r2 = client.post("/api/v1/auth/login", json={"username": "nobody", "password": "wrong"}, headers=H)
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["detail"] == r2.json()["detail"]
    assert r1.headers["content-type"] == "application/problem+json"
    rows = db.query(AuditLog).filter(AuditLog.action == "auth.login").all()
    assert [r.outcome for r in rows] == ["failure", "failure"]
    assert {r.details["reason"] for r in rows} == {"bad_password", "unknown_user"}


def test_lockout_after_five_failures(client, db):
    secret = pyotp.random_base32()
    make_user(db, "bob", ["soc_analyst"], totp=secret)
    for _ in range(5):
        client.post("/api/v1/auth/login", json={"username": "bob", "password": "nope"}, headers=H)
    r = client.post("/api/v1/auth/login", json={"username": "bob", "password": PASSWORD}, headers=H)
    assert r.status_code == 401


def test_totp_code_cannot_be_replayed(client, db):
    secret = pyotp.random_base32()
    make_user(db, "carol", ["soc_analyst"], totp=secret)
    sign_in(client, "carol", secret)
    client.post("/api/v1/auth/logout", headers=H)
    client.post("/api/v1/auth/login", json={"username": "carol", "password": PASSWORD}, headers=H)
    r = client.post("/api/v1/auth/mfa/verify", json={"code": code_for(secret)}, headers=H)
    assert r.status_code == 401


def test_session_token_rotates_after_mfa_and_cookie_flags(client, db):
    secret = pyotp.random_base32()
    make_user(db, "dave", ["soc_analyst"], totp=secret)
    r = client.post("/api/v1/auth/login", json={"username": "dave", "password": PASSWORD}, headers=H)
    pre = client.cookies.get("cs_session")
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    client.post("/api/v1/auth/mfa/verify", json={"code": code_for(secret)}, headers=H)
    post = client.cookies.get("cs_session")
    assert pre != post
    rows = db.query(SessionRow).all()
    assert len(rows) == 2 and sum(r.revoked_at is None for r in rows) == 1
    # Only the HMAC of the token is stored.
    assert all(post.encode() not in r.token_hash for r in rows)


def test_logout_revokes_session(client, login_as):
    login_as(["soc_analyst"])
    assert client.get("/api/v1/dashboard/health").status_code == 200
    assert client.post("/api/v1/auth/logout", headers=H).status_code == 204
    assert client.get("/api/v1/dashboard/health").status_code == 401


def test_csrf_header_required_for_writes(client, db):
    make_user(db, "erin", ["soc_analyst"])
    r = client.post("/api/v1/auth/login", json={"username": "erin", "password": PASSWORD})
    assert r.status_code == 403
    assert "x-cs-request" in r.json()["detail"]


def test_unknown_fields_rejected(client):
    r = client.post("/api/v1/auth/login", json={"username": "x", "password": "y", "admin": True}, headers=H)
    assert r.status_code == 422


def test_password_change_requires_current_password(client, login_as):
    login_as(["soc_analyst"])
    r = client.post("/api/v1/auth/password",
                    json={"current_password": "wrong", "new_password": "An0ther-Strong-Pass"}, headers=H)
    assert r.status_code == 400
