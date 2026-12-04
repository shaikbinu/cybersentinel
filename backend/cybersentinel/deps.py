"""Authentication and authorisation dependencies.

Every API route declares ``Depends(require("<permission>"))``; anything else is refused. The UI only
hides what the API would refuse anyway.
"""

import ipaddress
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from fastapi import Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit, rbac
from .config import get_settings
from .db import get_db
from .errors import Problem
from .models import SessionRow, User
from .security import token_hash

COOKIE = "cs_session"

# Login stages, in order. Only "active" sessions reach permission-checked routes.
STAGE_MFA = "mfa"
STAGE_MFA_ENROLL = "mfa_enroll"
STAGE_PASSWORD_CHANGE = "password_change"  # noqa: S105 (a stage name)
STAGE_ACTIVE = "active"


def stage_of(sess: SessionRow) -> str:
    if not sess.mfa_ok:
        return STAGE_MFA if sess.user.totp_confirmed else STAGE_MFA_ENROLL
    if sess.user.must_change_password:
        return STAGE_PASSWORD_CHANGE
    return STAGE_ACTIVE


@dataclass
class Principal:
    user: User
    session: SessionRow
    stage: str
    permissions: set[str]

    @property
    def id(self):
        return self.user.id


def client_ip(request: Request) -> str | None:
    # NGINX sets X-Real-IP to the TCP peer; the API port is reachable only from the cs_app network.
    raw = request.headers.get("x-real-ip") or (request.client.host if request.client else None)
    try:
        return str(ipaddress.ip_address(raw)) if raw else None
    except ValueError:
        return None


def _load_session(request: Request, db: Session) -> SessionRow | None:
    token = request.cookies.get(COOKIE)
    if not token or len(token) > 128:
        return None
    sess = db.execute(select(SessionRow).where(SessionRow.token_hash == token_hash(token))).scalar_one_or_none()
    if sess is None or sess.revoked_at is not None:
        return None
    now = datetime.now(UTC)
    s = get_settings()
    if now >= sess.expires_at or sess.user.disabled:
        return None
    if sess.mfa_ok and now - sess.last_seen_at > timedelta(minutes=s.session_idle_minutes):
        return None
    return sess


def current_session(request: Request, db: Session = Depends(get_db)) -> Principal:
    """Any authenticated session, including one still in a login stage (MFA, password change)."""
    sess = _load_session(request, db)
    if sess is None:
        raise Problem(401, "Sign in required")
    if sess.mfa_ok:
        now = datetime.now(UTC)
        if now - sess.last_seen_at > timedelta(seconds=30):  # limit write load
            sess.last_seen_at = now
            db.commit()
    stage = stage_of(sess)
    perms = rbac.permissions_for(sess.user.role_codes) if stage == STAGE_ACTIVE else set()
    request.state.principal_id = sess.user_id
    return Principal(sess.user, sess, stage, perms)


def require_stage(*stages: str):
    def dep(p: Principal = Depends(current_session)) -> Principal:
        if p.stage not in stages:
            raise Problem(403, f"Not allowed at login stage '{p.stage}'", extra={"stage": p.stage})
        return p
    dep.stages = stages  # type: ignore[attr-defined]
    return dep


def active_user(p: Principal = Depends(current_session)) -> Principal:
    if p.stage != STAGE_ACTIVE:
        raise Problem(403, "Finish signing in first", extra={"stage": p.stage})
    return p


def require(*any_of: str):
    """Allow the call when the user holds at least one of the listed permissions."""
    unknown = set(any_of) - rbac.PERMISSIONS.keys()
    if unknown:
        raise ValueError(f"unknown permissions {sorted(unknown)}")

    def dep(request: Request, p: Principal = Depends(active_user), db: Session = Depends(get_db)) -> Principal:
        if not p.permissions.intersection(any_of):
            audit.record(db, "authz.denied", outcome="denied", actor_id=p.user.id, actor=p.user.username,
                         ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                         details={"method": request.method, "path": request.url.path, "required": list(any_of)})
            db.commit()
            raise Problem(403, "You do not have permission for this action", extra={"required": list(any_of)})
        return p
    dep.permissions = any_of  # type: ignore[attr-defined]
    return dep
