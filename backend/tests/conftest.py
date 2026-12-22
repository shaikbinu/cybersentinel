"""Tests run against a real PostgreSQL (16 or 17). Set CS_TEST_ADMIN_URL to a superuser URL, for example
postgresql+psycopg://postgres@localhost:5432/postgres . Each test run creates and drops its own database."""

import os
import secrets
import time
import uuid
from datetime import UTC, datetime

import pyotp
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

SECRET = secrets.token_urlsafe(48)  # random per run
ADMIN_URL = os.environ.get("CS_TEST_ADMIN_URL", "postgresql+psycopg://postgres@localhost:5432/postgres")
DB_NAME = f"cs_test_{uuid.uuid4().hex[:8]}"
TEST_URL = make_url(ADMIN_URL).set(database=DB_NAME).render_as_string(hide_password=False)

os.environ["CS_DATABASE_URL"] = TEST_URL
os.environ["CS_SECRET_KEY"] = SECRET
os.environ["CS_COOKIE_SECURE"] = "false"   # TestClient talks plain http

from fastapi.testclient import TestClient  # noqa: E402

from cybersentinel import audit, rbac  # noqa: E402
from cybersentinel.bootstrap import migrate, sync_catalogue  # noqa: E402
from cybersentinel.db import _sessionmaker  # noqa: E402
from cybersentinel.main import create_app  # noqa: E402
from cybersentinel.models import User, UserRole  # noqa: E402
from cybersentinel.security import decrypt_totp_secret, hash_password  # noqa: E402

PASSWORD = "Str0ng-Pass-For-Tests"
H = {"X-CS-Request": "1"}


@pytest.fixture(scope="session", autouse=True)
def database():
    admin = create_engine(ADMIN_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE DATABASE "{DB_NAME}"'))
    eng = create_engine(TEST_URL, isolation_level="AUTOCOMMIT")
    with eng.connect() as c:
        c.execute(text("CREATE EXTENSION IF NOT EXISTS pgcrypto"))
    eng.dispose()
    migrate(TEST_URL)
    db = _sessionmaker()()
    sync_catalogue(db)
    db.close()
    yield
    from cybersentinel.db import get_engine
    get_engine().dispose()
    with admin.connect() as c:
        c.execute(text(f'DROP DATABASE IF EXISTS "{DB_NAME}" WITH (FORCE)'))
    admin.dispose()


@pytest.fixture(autouse=True)
def clean(database):
    yield
    eng = create_engine(TEST_URL)
    with eng.begin() as c:
        # Superuser-only switch that skips the append-only triggers, so each test starts empty.
        c.execute(text("SET session_replication_role = replica"))
        c.execute(text("DELETE FROM core.alert_suppressions WHERE created_by <> 'system'"))
        c.execute(text("TRUNCATE core.sessions, core.user_roles, core.users, audit.audit_log, intel.feed_items, "
                       "intel.feed_status, intel.indicators, events.incident_notes, events.incident_alerts, "
                       "events.incidents, events.alerts, assets.endpoints, core.connector_status, core.ai_requests, "
                       "core.integrations, core.egress_hosts, intel.lookups, ad.findings, ad.assessments, "
                       "intel.knowledge_docs, intel.knowledge_chunks, events.m365_signin_seen, "
                       "events.exposed_accounts, events.darkweb_records, events.darkweb_imports, "
                       "assets.vulnerabilities, intel.kev, "
                       "assets.ad_computers, core.noise_proposals, core.notifications, core.settings, "
                       "core.response_actions "
                       "RESTART IDENTITY"))
    eng.dispose()


@pytest.fixture
def db():
    s = _sessionmaker()()
    yield s
    s.close()


@pytest.fixture
def client():
    with TestClient(create_app()) as c:
        yield c


def make_user(db, username: str, roles: list[str], *, org: str | None = None, password: str = PASSWORD,
              must_change: bool = False, totp: str | None = None) -> User:
    from cybersentinel.security import encrypt_totp_secret
    org = org or rbac.ROLES[roles[0]].org
    now = datetime.now(UTC)
    u = User(username=username, display_name=username.title(), org=org, password_hash=hash_password(password),
             must_change_password=must_change, created_at=now, updated_at=now)
    u.roles = [UserRole(role_code=r, granted_at=now) for r in roles]
    db.add(u)
    db.flush()
    if totp:
        u.totp_secret_enc = encrypt_totp_secret(totp, str(u.id))
        u.totp_confirmed = True
    db.commit()
    return u


def code_for(secret: str, offset_steps: int = 0) -> str:
    return pyotp.TOTP(secret).at(time.time() + offset_steps * 30)


def sign_in(client, username: str, secret: str, password: str = PASSWORD) -> None:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password}, headers=H)
    assert r.status_code == 200, r.text
    assert r.json()["stage"] == "mfa"
    r = client.post("/api/v1/auth/mfa/verify", json={"code": code_for(secret)}, headers=H)
    assert r.status_code == 200, r.text


@pytest.fixture
def login_as(client, db):
    """Create a fully enrolled user with the given roles and sign the test client in as them."""
    def _login(roles: list[str], username: str | None = None, org: str | None = None) -> User:
        secret = pyotp.random_base32()
        u = make_user(db, username or f"u{uuid.uuid4().hex[:8]}", roles, org=org, totp=secret)
        sign_in(client, u.username, secret)
        return u
    return _login


__all__ = ["H", "PASSWORD", "audit", "code_for", "decrypt_totp_secret", "make_user", "sign_in"]
