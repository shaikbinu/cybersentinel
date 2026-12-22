"""Response: containment actions with human approval.

Step 1 of Phase 3 is the approval workflow only. Cyber Sentinel holds no account that can change anything on a
protected system, so it carries out nothing itself: an approved action is done by hand in the system named here and
then recorded as carried out. Later steps replace "by hand" with a connector, one action at a time, and keep these
rules:
  - one person asks (response.request) and gives the reason,
  - another person approves (response.approve) with a fresh authentication code; the requester may approve their own
    request only when nobody else holds response.approve, and that is recorded,
  - a request nobody decides within 24 hours expires: an old approval must not fire on a changed situation,
  - every action says how to undo it, and undoing is recorded too,
  - every step is written to the audit log.
"""

import ipaddress
import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, rbac
from .models import ResponseAction, User

REQUEST = "response.request"
APPROVE = "response.approve"
EXPIRY = timedelta(hours=24)
OPEN = ("pending", "approved")              # still to be decided or carried out
SHOWN = 200


@dataclass(frozen=True)
class Action:
    key: str
    label: str
    system: str
    target_kind: str        # host / address / account
    target_label: str
    about: str
    by_hand: str
    undo: str


ACTIONS: dict[str, Action] = {a.key: a for a in [
    Action("isolate_endpoint", "Isolate a computer from the network", "SentinelOne", "host", "Computer name",
           "Cuts the computer off from the network. It stays reachable by SentinelOne, so it can be examined and "
           "reconnected.",
           "In the SentinelOne console open Sentinels, select the endpoint, then Actions, Disconnect from network.",
           "In the SentinelOne console open Sentinels, select the endpoint, then Actions, Reconnect to network."),
    Action("block_address", "Block an address on the firewall", "Firewall", "address", "IP address",
           "Stops traffic to and from one address at the perimeter firewall.",
           "On the firewall add the address to the blocked-address group that the deny policy uses.",
           "Remove the address from the blocked-address group."),
    Action("disable_account", "Disable a user account", "Active Directory or Microsoft 365", "account",
           "Account name",
           "Stops the account signing in. Sessions that are already open need revoking as well.",
           "Disable the account in Active Directory Users and Computers. For a cloud account block sign-in in the "
           "Microsoft 365 admin centre and revoke its sessions.",
           "Enable the account again, and allow sign-in in Microsoft 365 if it was blocked there."),
]}

_HOST = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_ACCOUNT = re.compile(r"[A-Za-z0-9._-]{1,64}(@[A-Za-z0-9.-]{1,190})?|[A-Za-z0-9.-]{1,64}\\[A-Za-z0-9._$-]{1,64}")


def clean_target(action: Action, raw: str) -> str:
    """The target in its stored form. ValueError with a message for the person when it is not usable."""
    t = raw.strip()
    if action.target_kind == "address":
        try:
            ip = ipaddress.ip_address(t)
        except ValueError:
            raise ValueError("Enter one IP address, for example 203.0.113.7") from None
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
            raise ValueError("This address cannot be blocked")
        return str(ip)
    if action.target_kind == "host":
        if not _HOST.fullmatch(t):
            raise ValueError("Enter the computer name: letters, digits, dot, dash and underscore only")
        return t
    if not _ACCOUNT.fullmatch(t):
        raise ValueError("Enter the account as name, name@domain or DOMAIN\\name")
    return t


def open_duplicate(db: Session, action: str, target: str) -> ResponseAction | None:
    """A request for the same action on the same target that is still waiting or approved."""
    return db.execute(select(ResponseAction).where(
        ResponseAction.action == action, func.lower(ResponseAction.target) == target.lower(),
        ResponseAction.status.in_(OPEN)).limit(1)).scalar_one_or_none()


def approvers(db: Session) -> list[str]:
    users = db.execute(select(User).where(User.disabled.is_(False))).scalars()
    return sorted(u.username for u in users if APPROVE in rbac.permissions_for(u.role_codes))


def why_not_approve(row: ResponseAction, username: str, permissions: set[str], approver_names: list[str]) -> str | None:
    """Why this person may not approve this request, or None when they may."""
    if APPROVE not in permissions:
        return "Your role cannot approve response actions"
    if row.requested_by == username and len(approver_names) >= 2:
        return "Another person must approve an action you requested"
    return None


def sweep(db: Session, now: datetime) -> int:
    """Expire waiting requests past their time. The caller commits when the result is not zero."""
    rows = db.execute(select(ResponseAction).where(ResponseAction.status == "pending",
                                                   ResponseAction.expires_at <= now)).scalars().all()
    for row in rows:
        row.status = "expired"
        audit.record(db, "response.expired", actor="system", object_type="response_action", object_id=str(row.id),
                     details={"action": row.action, "target": row.target, "requested_by": row.requested_by})
    return len(rows)


def as_dict(row: ResponseAction, username: str, permissions: set[str], approver_names: list[str]) -> dict:
    a = ACTIONS.get(row.action)
    why = why_not_approve(row, username, permissions, approver_names) if row.status == "pending" else None
    mine = row.requested_by == username
    return {
        "id": row.id, "created_at": row.created_at, "action": row.action, "label": a.label if a else row.action,
        "system": row.system, "target": row.target, "reason": row.reason, "incident_id": row.incident_id,
        "status": row.status, "requested_by": row.requested_by, "expires_at": row.expires_at,
        "decided_by": row.decided_by, "decided_at": row.decided_at, "decision_note": row.decision_note,
        "self_approved": row.self_approved,
        "closed_by": row.closed_by, "closed_at": row.closed_at, "closed_note": row.closed_note,
        "done_by": row.done_by, "done_at": row.done_at, "done_note": row.done_note,
        "undone_by": row.undone_by, "undone_at": row.undone_at, "undone_note": row.undone_note,
        "by_hand": a.by_hand if a else "", "undo": a.undo if a else "",
        "can_approve": row.status == "pending" and why is None, "why_not": why,
        "can_reject": row.status == "pending" and APPROVE in permissions,
        "can_cancel": row.status in OPEN and (mine or APPROVE in permissions),
        "can_record": row.status in ("approved", "done"),
    }


def page(db: Session, username: str, permissions: set[str]) -> dict:
    names = approvers(db)
    rows = db.execute(select(ResponseAction).order_by(ResponseAction.id.desc()).limit(SHOWN)).scalars().all()
    return {
        "automatic": False,       # nothing is carried out by Cyber Sentinel itself yet
        "can_request": REQUEST in permissions, "can_approve": APPROVE in permissions,
        "approvers": len(names), "expiry_hours": int(EXPIRY.total_seconds() // 3600),
        "actions": [{"key": a.key, "label": a.label, "system": a.system, "target_label": a.target_label,
                     "about": a.about, "by_hand": a.by_hand, "undo": a.undo} for a in ACTIONS.values()],
        "rows": [as_dict(r, username, permissions, names) for r in rows],
    }
