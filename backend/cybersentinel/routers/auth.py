"""Sign-in flow: password -> TOTP (enrol on first sign-in) -> forced password change -> active session.

Sessions are opaque random tokens in a Secure, HttpOnly, SameSite=Strict cookie; only an HMAC of the
token is stored. The token is rotated when MFA succeeds so a pre-MFA token never becomes a full session.
"""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from .. import audit, rbac
from ..config import get_settings
from ..db import get_db, set_scope
from ..deps import (
    COOKIE,
    STAGE_ACTIVE,
    STAGE_MFA,
    STAGE_MFA_ENROLL,
    STAGE_PASSWORD_CHANGE,
    Principal,
    client_ip,
    current_session,
    require_stage,
    stage_of,
)
from ..errors import Problem
from ..models import Customer, SessionRow, User
from ..schemas import (
    CustomerRef,
    LoginIn,
    MeOut,
    MfaEnrollOut,
    MfaVerifyIn,
    PasswordChangeIn,
    ScopeIn,
    StageOut,
)
from ..security import (
    decrypt_totp_secret,
    encrypt_totp_secret,
    hash_password,
    new_session_token,
    new_totp_secret,
    password_problems,
    token_hash,
    totp_uri,
    verify_password,
    verify_totp,
)

router = APIRouter(prefix="/auth", tags=["auth"])

_GENERIC_FAIL = "Invalid username or password"


def _trace(request: Request) -> str | None:
    return getattr(request.state, "trace_id", None)


def _set_cookie(response: Response, token: str, max_age: int) -> None:
    response.set_cookie(COOKIE, token, max_age=max_age, path="/", secure=get_settings().cookie_secure,
                        httponly=True, samesite="strict")


def _new_session(db: Session, user: User, request: Request, *, mfa_ok: bool, ttl: timedelta) -> tuple[str, SessionRow]:
    now = datetime.now(UTC)
    token = new_session_token()
    sess = SessionRow(token_hash=token_hash(token), user_id=user.id, mfa_ok=mfa_ok, created_at=now,
                      last_seen_at=now, expires_at=now + ttl, ip=client_ip(request),
                      user_agent=(request.headers.get("user-agent") or "")[:512])
    sess.user = user
    db.add(sess)
    return token, sess


@router.post("/login", response_model=StageOut)
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    s = get_settings()
    now = datetime.now(UTC)
    ip = client_ip(request)
    user = db.execute(select(User).where(User.username == body.username).with_for_update()).scalar_one_or_none()
    ok = verify_password(user.password_hash if user else None, body.password)
    if user is not None and user.customer_id is not None:
        # A customer user's sign-in attempts belong to their own organisation's audit trail; an unknown name or a
        # provider account is a platform event, which no customer sees.
        set_scope(db, user.customer_id)

    if user is None or user.disabled or not ok or (user.locked_until and user.locked_until > now):
        reason = ("unknown_user" if user is None else "disabled" if user.disabled
                  else "locked" if user.locked_until and user.locked_until > now else "bad_password")
        if user is not None and reason == "bad_password":
            user.failed_logins += 1
            if user.failed_logins >= s.login_max_failures:
                user.locked_until = now + timedelta(minutes=s.login_lockout_minutes)
                user.failed_logins = 0
                reason = "bad_password_locked"
        audit.record(db, "auth.login", outcome="failure", actor_id=user.id if user else None,
                     actor=body.username[:64], ip=ip, trace_id=_trace(request), details={"reason": reason})
        db.commit()
        raise Problem(401, _GENERIC_FAIL)

    user.failed_logins = 0
    user.locked_until = None
    token, sess = _new_session(db, user, request, mfa_ok=False, ttl=timedelta(minutes=s.pending_login_minutes))
    audit.record(db, "auth.password_ok", actor_id=user.id, actor=user.username, ip=ip, trace_id=_trace(request))
    db.commit()
    _set_cookie(response, token, s.pending_login_minutes * 60)
    return StageOut(stage=stage_of(sess))


@router.post("/mfa/enroll", response_model=MfaEnrollOut)
def mfa_enroll(request: Request, p: Principal = Depends(require_stage(STAGE_MFA_ENROLL)),
               db: Session = Depends(get_db)):
    """Issue a new TOTP seed. It only takes effect after a valid code is verified."""
    secret = new_totp_secret()
    p.user.totp_secret_enc = encrypt_totp_secret(secret, str(p.user.id))
    p.user.totp_last_step = None
    audit.record(db, "auth.mfa_enroll_started", actor_id=p.user.id, actor=p.user.username,
                 ip=client_ip(request), trace_id=_trace(request))
    db.commit()
    return MfaEnrollOut(secret=secret, otpauth_uri=totp_uri(secret, p.user.username))


@router.post("/mfa/verify", response_model=StageOut)
def mfa_verify(body: MfaVerifyIn, request: Request, response: Response,
               p: Principal = Depends(require_stage(STAGE_MFA, STAGE_MFA_ENROLL)), db: Session = Depends(get_db)):
    s = get_settings()
    user = p.user
    ip = client_ip(request)
    if user.totp_secret_enc is None:
        raise Problem(409, "Start MFA enrolment first")
    step = verify_totp(decrypt_totp_secret(user.totp_secret_enc, str(user.id)), body.code, user.totp_last_step)
    if step is None:
        user.failed_logins += 1
        if user.failed_logins >= s.login_max_failures:
            user.locked_until = datetime.now(UTC) + timedelta(minutes=s.login_lockout_minutes)
            user.failed_logins = 0
            p.session.revoked_at = datetime.now(UTC)
        audit.record(db, "auth.mfa", outcome="failure", actor_id=user.id, actor=user.username, ip=ip,
                     trace_id=_trace(request))
        db.commit()
        raise Problem(401, "Invalid code")

    enrolling = not user.totp_confirmed
    user.totp_confirmed = True
    user.totp_last_step = step
    user.failed_logins = 0
    user.last_login_at = datetime.now(UTC)
    # Rotate: the pre-MFA session ends, a fresh full session starts.
    p.session.revoked_at = datetime.now(UTC)
    token, sess = _new_session(db, user, request, mfa_ok=True, ttl=timedelta(hours=s.session_absolute_hours))
    audit.record(db, "auth.mfa_enrolled" if enrolling else "auth.login", actor_id=user.id, actor=user.username,
                 ip=ip, trace_id=_trace(request))
    db.commit()
    _set_cookie(response, token, s.session_absolute_hours * 3600)
    return StageOut(stage=stage_of(sess))


@router.post("/password", response_model=StageOut)
def change_password(body: PasswordChangeIn, request: Request,
                    p: Principal = Depends(require_stage(STAGE_PASSWORD_CHANGE, STAGE_ACTIVE)),
                    db: Session = Depends(get_db)):
    user = p.user
    if not verify_password(user.password_hash, body.current_password):
        audit.record(db, "auth.password_change", outcome="failure", actor_id=user.id, actor=user.username,
                     ip=client_ip(request), trace_id=_trace(request), details={"reason": "bad_current"})
        db.commit()
        raise Problem(400, "Current password is wrong")
    problems = password_problems(body.new_password, user.username)
    if body.new_password == body.current_password:
        problems.append("must differ from the current password")
    if problems:
        raise Problem(400, "Password does not meet the policy", extra={"problems": problems})
    user.password_hash = hash_password(body.new_password)
    user.must_change_password = False
    user.password_changed_at = datetime.now(UTC)
    # End every other session of this user.
    db.execute(update(SessionRow).where(SessionRow.user_id == user.id, SessionRow.id != p.session.id,
                                        SessionRow.revoked_at.is_(None)).values(revoked_at=datetime.now(UTC)))
    audit.record(db, "auth.password_change", actor_id=user.id, actor=user.username, ip=client_ip(request),
                 trace_id=_trace(request))
    db.commit()
    return StageOut(stage=stage_of(p.session))


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response, p: Principal = Depends(current_session),
           db: Session = Depends(get_db)):
    p.session.revoked_at = datetime.now(UTC)
    audit.record(db, "auth.logout", actor_id=p.user.id, actor=p.user.username, ip=client_ip(request),
                 trace_id=_trace(request))
    db.commit()
    response.delete_cookie(COOKIE, path="/", secure=get_settings().cookie_secure, httponly=True, samesite="strict")
    response.status_code = 204
    return response


@router.get("/me", response_model=MeOut)
def me(p: Principal = Depends(current_session), db: Session = Depends(get_db)):
    customers: list[Customer] = []
    if p.stage == STAGE_ACTIVE:   # nothing about customers before sign-in is complete
        q = select(Customer).order_by(Customer.name)
        if p.user.org == rbac.CUSTOMER:
            q = q.where(Customer.id == p.user.customer_id)
        else:
            q = q.where(Customer.active.is_(True))
        customers = list(db.execute(q).scalars())
    refs = [CustomerRef(id=c.id, name=c.name) for c in customers]
    return MeOut(id=p.user.id, username=p.user.username, display_name=p.user.display_name, org=p.user.org,
                 roles=p.user.role_codes, permissions=sorted(p.permissions), stage=p.stage,
                 server_time=datetime.now(UTC), display_timezone=get_settings().display_timezone,
                 customer=next((r for r in refs if r.id == p.customer_id), None), customers=refs)


@router.post("/scope", response_model=MeOut)
def choose_customer(body: ScopeIn, request: Request, p: Principal = Depends(require_stage(STAGE_ACTIVE)),
                    db: Session = Depends(get_db)):
    """Provider staff pick the customer this session works for, or all of them. From the next request on, the
    database shows this session only that customer's rows. A customer user cannot change theirs."""
    if p.user.org == rbac.CUSTOMER:
        raise Problem(403, "Your account belongs to one organisation")
    if body.customer_id is not None:
        chosen = db.get(Customer, body.customer_id)
        if chosen is None or not chosen.active:
            raise Problem(400, "Unknown customer")
    if body.customer_id != p.session.scope_customer_id:
        p.session.scope_customer_id = body.customer_id
        audit.record(db, "auth.scope", actor_id=p.user.id, actor=p.user.username, ip=client_ip(request),
                     trace_id=_trace(request), details={"customer_id": body.customer_id})
        db.commit()
    set_scope(db, body.customer_id)
    p.customer_id = body.customer_id
    return me(p, db)
