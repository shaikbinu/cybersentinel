"""Users, roles and the audit log (Administration area)."""

import base64
import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from .. import audit, rbac
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import AuditLog, Customer, SessionRow, User, UserRole
from ..schemas import (
    AuditOut,
    ChainOut,
    CustomerCreateIn,
    CustomerOut,
    CustomerPatchIn,
    Page,
    RoleOut,
    TempPasswordOut,
    UserCreatedOut,
    UserCreateIn,
    UserOut,
    UserPatchIn,
)
from ..security import generate_temporary_password, hash_password

router = APIRouter(prefix="/admin", tags=["admin"])

can_manage_users = require("users.manage", "users.manage.customer")


def _out(u: User) -> UserOut:
    now = datetime.now(UTC)
    return UserOut(id=u.id, username=u.username, display_name=u.display_name, email=u.email, org=u.org,
                   roles=u.role_codes, disabled=u.disabled, mfa_enrolled=u.totp_confirmed,
                   must_change_password=u.must_change_password,
                   locked=bool(u.locked_until and u.locked_until > now), last_login_at=u.last_login_at,
                   created_at=u.created_at, customer_id=u.customer_id)


def _full_admin(p: Principal) -> bool:
    return "users.manage" in p.permissions


def _check_scope(p: Principal, org: str, customer_id: int | None) -> None:
    """Customer Administrators manage the users of their own customer only."""
    if _full_admin(p):
        return
    if org != rbac.CUSTOMER:
        raise Problem(403, "Customer administrators can manage customer users only")
    if p.user.customer_id is None or customer_id != p.user.customer_id:
        raise Problem(404, "User not found")   # do not reveal that another customer has this user


def _customer_for_new_user(db: Session, p: Principal, org: str, wanted: int | None) -> int | None:
    """The customer a new user will belong to: none for provider staff, exactly one for a customer user."""
    if org != rbac.CUSTOMER:
        if wanted is not None:
            raise Problem(400, "Only customer users belong to a customer")
        return None
    if not _full_admin(p):
        if p.user.customer_id is None or wanted not in (None, p.user.customer_id):
            raise Problem(403, "You can add users to your own organisation only")
        return p.user.customer_id
    if wanted is not None:
        if db.get(Customer, wanted) is None:
            raise Problem(400, "Unknown customer")
        return wanted
    ids = db.execute(select(Customer.id).where(Customer.active.is_(True)).limit(2)).scalars().all()
    if len(ids) != 1:
        raise Problem(400, "Choose the customer this user belongs to")
    return ids[0]


def _check_roles(org: str, roles: list[str]) -> list[str]:
    roles = sorted(set(roles))
    unknown = [r for r in roles if r not in rbac.ROLES]
    if unknown:
        raise Problem(400, f"Unknown roles: {', '.join(unknown)}")
    wrong = [r for r in roles if r not in rbac.roles_allowed_for_org(org)]
    if wrong:
        raise Problem(400, f"Roles not allowed for {org} users: {', '.join(wrong)}")
    return roles


def _get_user(db: Session, user_id: uuid.UUID) -> User:
    user = db.get(User, user_id, with_for_update=True)
    if user is None:
        raise Problem(404, "User not found")
    return user


def _active_platform_admins(db: Session) -> int:
    return db.execute(
        select(func.count()).select_from(User).join(UserRole)
        .where(UserRole.role_code == "platform_admin", User.disabled.is_(False))
    ).scalar_one()


def _revoke_sessions(db: Session, user_id: uuid.UUID) -> None:
    db.execute(update(SessionRow).where(SessionRow.user_id == user_id, SessionRow.revoked_at.is_(None))
               .values(revoked_at=datetime.now(UTC)))


def _audit(db: Session, p: Principal, request: Request, action: str, user: User, details: dict | None = None):
    audit.record(db, action, actor_id=p.user.id, actor=p.user.username, object_type="user",
                 object_id=str(user.id), ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details={"username": user.username, **(details or {})})


@router.get("/users", response_model=list[UserOut])
def list_users(p: Principal = Depends(can_manage_users), db: Session = Depends(get_db)):
    q = select(User).order_by(User.username)
    if not _full_admin(p):
        q = q.where(User.org == rbac.CUSTOMER, User.customer_id == p.user.customer_id)
    elif p.customer_id is not None:   # provider staff looking at one customer: that customer's users
        q = q.where(User.customer_id == p.customer_id)
    return [_out(u) for u in db.execute(q).scalars()]


@router.post("/users", response_model=UserCreatedOut, status_code=201)
def create_user(body: UserCreateIn, request: Request, p: Principal = Depends(can_manage_users),
                db: Session = Depends(get_db)):
    customer_id = _customer_for_new_user(db, p, body.org, body.customer_id)
    _check_scope(p, body.org, customer_id)
    roles = _check_roles(body.org, body.roles)
    if db.execute(select(User.id).where(User.username == body.username)).first():
        raise Problem(409, "Username already exists")
    now = datetime.now(UTC)
    temp = generate_temporary_password()
    user = User(username=body.username, display_name=body.display_name, email=body.email, org=body.org,
                customer_id=customer_id,
                password_hash=hash_password(temp), must_change_password=True, created_at=now, updated_at=now)
    user.roles = [UserRole(role_code=r, granted_by=p.user.id, granted_at=now) for r in roles]
    db.add(user)
    db.flush()
    _audit(db, p, request, "user.create", user, {"org": body.org, "roles": roles, "customer_id": customer_id})
    db.commit()
    return UserCreatedOut(user=_out(user), temporary_password=temp)


@router.patch("/users/{user_id}", response_model=UserOut)
def patch_user(user_id: uuid.UUID, body: UserPatchIn, request: Request, p: Principal = Depends(can_manage_users),
               db: Session = Depends(get_db)):
    user = _get_user(db, user_id)
    _check_scope(p, user.org, user.customer_id)
    changes: dict = {}
    was_admin = "platform_admin" in user.role_codes and not user.disabled

    if body.display_name is not None and body.display_name != user.display_name:
        user.display_name = body.display_name
        changes["display_name"] = body.display_name
    if "email" in body.model_fields_set and body.email != user.email:
        user.email = body.email
        changes["email"] = body.email
    if body.roles is not None:
        roles = _check_roles(user.org, body.roles)
        if roles != user.role_codes:
            if user.id == p.user.id:
                raise Problem(400, "You cannot change your own roles")
            now = datetime.now(UTC)
            changes["roles"] = {"from": user.role_codes, "to": roles}
            user.roles = [ur for ur in user.roles if ur.role_code in roles]
            user.roles += [UserRole(role_code=r, granted_by=p.user.id, granted_at=now)
                           for r in roles if r not in changes["roles"]["from"]]
    if body.disabled is not None and body.disabled != user.disabled:
        if user.id == p.user.id:
            raise Problem(400, "You cannot disable your own account")
        user.disabled = body.disabled
        changes["disabled"] = body.disabled
        if body.disabled:
            _revoke_sessions(db, user.id)
    if not changes:
        return _out(user)

    user.updated_at = datetime.now(UTC)
    db.flush()
    still_admin = "platform_admin" in user.role_codes and not user.disabled
    if was_admin and not still_admin and _active_platform_admins(db) == 0:
        db.rollback()
        raise Problem(409, "At least one active Platform Administrator must remain")
    if "roles" in changes:
        _revoke_sessions(db, user.id)  # new permissions apply from the next sign-in
    _audit(db, p, request, "user.update", user, changes)
    db.commit()
    return _out(user)


@router.post("/users/{user_id}/reset-password", response_model=TempPasswordOut)
def reset_password(user_id: uuid.UUID, request: Request, p: Principal = Depends(can_manage_users),
                   db: Session = Depends(get_db)):
    user = _get_user(db, user_id)
    _check_scope(p, user.org, user.customer_id)
    if user.id == p.user.id:
        raise Problem(400, "Use Change password for your own account")
    temp = generate_temporary_password()
    user.password_hash = hash_password(temp)
    user.must_change_password = True
    user.failed_logins = 0
    user.locked_until = None
    user.updated_at = datetime.now(UTC)
    _revoke_sessions(db, user.id)
    _audit(db, p, request, "user.reset_password", user)
    db.commit()
    return TempPasswordOut(temporary_password=temp)


@router.post("/users/{user_id}/reset-mfa", status_code=204)
def reset_mfa(user_id: uuid.UUID, request: Request, p: Principal = Depends(can_manage_users),
              db: Session = Depends(get_db)):
    user = _get_user(db, user_id)
    _check_scope(p, user.org, user.customer_id)
    if user.id == p.user.id:
        raise Problem(400, "Another administrator must reset your MFA")
    user.totp_secret_enc = None
    user.totp_confirmed = False
    user.totp_last_step = None
    user.updated_at = datetime.now(UTC)
    _revoke_sessions(db, user.id)
    _audit(db, p, request, "user.reset_mfa", user)
    db.commit()


def _customer_out(c: Customer, users: int) -> CustomerOut:
    return CustomerOut(id=c.id, slug=c.slug, name=c.name, active=c.active, users=users, created_at=c.created_at)


@router.get("/customers", response_model=list[CustomerOut])
def list_customers(p: Principal = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(User.customer_id, func.count()).where(User.customer_id.is_not(None))
                             .group_by(User.customer_id)).all())
    return [_customer_out(c, counts.get(c.id, 0)) for c in db.execute(select(Customer).order_by(Customer.id)).scalars()]


@router.post("/customers", response_model=CustomerOut, status_code=201)
def create_customer(body: CustomerCreateIn, request: Request, p: Principal = Depends(require("settings.manage")),
                    db: Session = Depends(get_db)):
    """A new customer starts empty: its own users, and later its own integrations and data. Nothing that exists
    moves to it."""
    if db.execute(select(Customer.id).where(Customer.slug == body.slug)).first():
        raise Problem(409, "That short name is already used")
    c = Customer(slug=body.slug, name=body.name)
    db.add(c)
    db.flush()
    audit.record(db, "customer.create", actor_id=p.user.id, actor=p.user.username, object_type="customer",
                 object_id=str(c.id), ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details={"slug": c.slug, "name": c.name})
    db.commit()
    return _customer_out(c, 0)


@router.patch("/customers/{customer_id}", response_model=CustomerOut)
def rename_customer(customer_id: int, body: CustomerPatchIn, request: Request,
                    p: Principal = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    c = db.get(Customer, customer_id, with_for_update=True)
    if c is None:
        raise Problem(404, "Customer not found")
    if body.name != c.name:
        was, c.name = c.name, body.name
        audit.record(db, "customer.rename", actor_id=p.user.id, actor=p.user.username, object_type="customer",
                     object_id=str(c.id), ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                     details={"from": was, "to": c.name})
        db.commit()
    users = db.execute(select(func.count()).select_from(User).where(User.customer_id == c.id)).scalar_one()
    return _customer_out(c, users)


@router.get("/roles", response_model=list[RoleOut])
def list_roles(p: Principal = Depends(can_manage_users)):
    roles = rbac.ROLES.values()
    if not _full_admin(p):
        roles = [r for r in roles if r.org == rbac.CUSTOMER]
    return [RoleOut(code=r.code, name=r.name, org=r.org, description=r.description,
                    permissions=sorted(r.permissions)) for r in roles]


def _decode_cursor(cursor: str | None) -> int | None:
    if not cursor:
        return None
    try:
        return int(base64.urlsafe_b64decode(cursor.encode()).decode())
    except (ValueError, UnicodeDecodeError) as exc:
        raise Problem(400, "Invalid cursor") from exc


@router.get("/audit", response_model=Page[AuditOut])
def list_audit(
    p: Principal = Depends(require("audit.read")),
    db: Session = Depends(get_db),
    limit: int = Query(50, ge=1, le=500),
    cursor: str | None = Query(None, max_length=64),
    action: str | None = Query(None, max_length=64),
    actor: str | None = Query(None, max_length=64),
    outcome: str | None = Query(None, pattern="^(success|failure|denied)$"),
):
    q = select(AuditLog).order_by(AuditLog.id.desc()).limit(limit + 1)
    before = _decode_cursor(cursor)
    if before is not None:
        q = q.where(AuditLog.id < before)
    if action:
        q = q.where(AuditLog.action.startswith(action, autoescape=True))
    if actor:
        q = q.where(AuditLog.actor == actor)
    if outcome:
        q = q.where(AuditLog.outcome == outcome)
    rows = db.execute(q).scalars().all()
    nxt = None
    if len(rows) > limit:
        rows = rows[:limit]
        nxt = base64.urlsafe_b64encode(str(rows[-1].id).encode()).decode()
    items = [AuditOut(id=r.id, ts=r.ts, actor=r.actor, action=r.action, object_type=r.object_type,
                      object_id=r.object_id, outcome=r.outcome, ip=str(r.ip) if r.ip else None,
                      details=r.details) for r in rows]
    return Page[AuditOut](items=items, next_cursor=nxt)


@router.get("/audit/verify", response_model=ChainOut)
def verify_audit(request: Request, p: Principal = Depends(require("audit.read")), db: Session = Depends(get_db)):
    result = audit.verify_chain(db)
    audit.record(db, "audit.verify", actor_id=p.user.id, actor=p.user.username, ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None), outcome="success" if result["ok"] else "failure",
                 details=result)
    db.commit()
    return ChainOut(**result)
