"""Response: containment actions with human approval.

An approved action is done by hand in the system named here and then recorded as carried out, with one exception:
isolating a computer can be carried out by Cyber Sentinel itself through SentinelOne (plan, carry_out below) when an
administrator stored a second SentinelOne token for it and switched it on. That is the only change Cyber Sentinel
makes on a protected system: disconnect one agent from the network, and reconnect it. The rules are the same either
way:
  - one person asks (response.request) and gives the reason,
  - another person approves (response.approve) with a fresh authentication code; the requester may approve their own
    request only when nobody else holds response.approve, and that is recorded,
  - a request nobody decides within 24 hours expires: an old approval must not fire on a changed situation,
  - every action says how to undo it, and undoing is recorded too,
  - every step is written to the audit log.
For an action Cyber Sentinel carries out itself there are three more:
  - the connector acts only within 30 minutes of the approval; after that the request fails and must be approved
    again (a connector that was down must not isolate a computer hours later),
  - at most 10 such approvals an hour, so one account cannot cut off the whole estate,
  - exactly one agent is named in each request to SentinelOne, never a filter that could match more.
"""

import ipaddress
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import audit, rbac
from .models import Endpoint, Integration, ResponseAction, User

REQUEST = "response.request"
APPROVE = "response.approve"
EXPIRY = timedelta(hours=24)
OPEN = ("pending", "approved")              # still to be decided or carried out
CANCELLABLE = ("pending", "approved", "failed")
SHOWN = 200
S1 = "sentinelone"
ISOLATE = "isolate_endpoint"
AUTO_WINDOW = timedelta(minutes=30)         # the connector acts on an approval only this long
MAX_AUTO_PER_HOUR = 10
WORKER = "cybersentinel"                    # recorded as the one who carried an action out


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


def isolation_ready(db: Session) -> tuple[bool, str]:
    """Whether Cyber Sentinel may isolate through SentinelOne itself, and why not."""
    from . import integrations
    r = Integration.find(db, S1)
    if r is None or not r.enabled:
        return False, "the SentinelOne integration is switched off"
    if "response_token" not in (r.secret_fields or []):
        return False, "no response token is stored for SentinelOne"
    if str(integrations.settings(db, S1).get("response_isolation") or "off") != "on":
        return False, "isolation by Cyber Sentinel is switched off on the SentinelOne integration"
    return True, ""


def plan(db: Session, row: ResponseAction, now: datetime | None = None) -> dict:
    """How this request would be carried out if it were approved now: by Cyber Sentinel (auto, with the agent) or
    by hand (with the reason, empty for actions that are always by hand)."""
    by_hand = {"auto": False, "agent_id": None, "agent": None, "why": ""}
    if row.action != ISOLATE:
        return by_hand
    ok, why = isolation_ready(db)
    if not ok:
        return {**by_hand, "why": why}
    agents = db.execute(select(Endpoint).where(Endpoint.source == S1,
                                               func.lower(Endpoint.name) == row.target.lower())).scalars().all()
    if not agents:
        return {**by_hand, "why": "SentinelOne has no agent with this computer name"}
    if len(agents) > 1:
        return {**by_hand, "why": f"{len(agents)} SentinelOne agents share this computer name"}
    a = agents[0]
    d = a.details if isinstance(a.details, dict) else {}
    if d.get("decommissioned") or d.get("uninstalled"):
        return {**by_hand, "why": "the SentinelOne agent on this computer is decommissioned or uninstalled"}
    since = (now or datetime.now(UTC)) - timedelta(hours=1)
    recent = db.execute(select(func.count()).select_from(ResponseAction).where(
        ResponseAction.auto.is_(True), ResponseAction.decided_at >= since)).scalar_one()
    if recent >= MAX_AUTO_PER_HOUR:
        return {**by_hand, "why": f"{MAX_AUTO_PER_HOUR} actions were already carried out by Cyber Sentinel in the "
                                  "last hour"}
    return {"auto": True, "agent_id": a.external_id, "why": "",
            "agent": {"name": a.name, "ip": a.ip, "os": a.os, "last_seen": a.last_seen, "status": a.status}}


def carry_out(db: Session, send: Callable[[str, str], int], now: datetime | None = None) -> dict:
    """Called by the SentinelOne connector on every pass: send approved isolations and asked-for reconnections.

    send(what, agent_id) performs "disconnect" or "connect" for exactly one agent and returns how many agents
    SentinelOne says it changed. Each request is committed on its own, with its audit row."""
    now = now or datetime.now(UTC)
    out = {"done": 0, "failed": 0}
    rows = db.execute(select(ResponseAction).where(
        ResponseAction.action == ISOLATE, ResponseAction.auto.is_(True),
        ResponseAction.status.in_(("approved", "undoing"))).order_by(ResponseAction.id).limit(20)
        .with_for_update(skip_locked=True).execution_options(populate_existing=True)).scalars().all()
    for row in rows:                                    # populate_existing: never act on a remembered, older state
        undo = row.status == "undoing"
        asked_at = row.undo_requested_at if undo else row.decided_at
        what = "connect" if undo else "disconnect"
        try:
            if asked_at is None or now - asked_at > AUTO_WINDOW:
                raise RuntimeError(f"not carried out within {int(AUTO_WINDOW.total_seconds() // 60)} minutes of the "
                                   "approval, so it was not sent; approve it again if it is still needed")
            ok, why = isolation_ready(db)
            if not ok:
                raise RuntimeError(f"not sent: {why}")
            if not row.agent_id:
                raise RuntimeError("not sent: the request names no SentinelOne agent")
            affected = send(what, row.agent_id)
            if affected != 1:
                raise RuntimeError(f"SentinelOne reported {affected} agents changed instead of 1; check the computer "
                                   "in the SentinelOne console")
        except (RuntimeError, PermissionError) as e:
            row.error = str(e)[:500]
            row.status = "done" if undo else "failed"       # a failed reconnect leaves the computer isolated
            out["failed"] += 1
            audit.record(db, f"response.{what}", outcome="failure", actor=WORKER, object_type="response_action",
                         object_id=str(row.id), details={"action": row.action, "target": row.target,
                                                         "agent_id": row.agent_id, "error": row.error})
        else:
            row.error = None
            if undo:
                row.status, row.undone_by, row.undone_at = "undone", row.undo_requested_by, now
                row.undone_note = row.undone_note or "Reconnected to the network by Cyber Sentinel through SentinelOne"
            else:
                row.status, row.done_by, row.done_at = "done", WORKER, now
                row.done_note = "Disconnected from the network by Cyber Sentinel through SentinelOne"
            out["done"] += 1
            audit.record(db, f"response.{what}", actor=WORKER, object_type="response_action", object_id=str(row.id),
                         details={"action": row.action, "target": row.target, "agent_id": row.agent_id,
                                  "approved_by": row.undo_requested_by if undo else row.decided_by})
        db.commit()
    return out


def as_dict(row: ResponseAction, username: str, permissions: set[str], approver_names: list[str],
            planned: dict | None = None) -> dict:
    a = ACTIONS.get(row.action)
    why = why_not_approve(row, username, permissions, approver_names) if row.status == "pending" else None
    mine = row.requested_by == username
    planned = planned or {}
    return {
        "auto": bool(planned.get("auto")) if row.status in ("pending", "failed") else row.auto,
        "auto_why": planned.get("why") or "", "agent": planned.get("agent"), "error": row.error,
        "undo_requested_by": row.undo_requested_by, "undo_requested_at": row.undo_requested_at,
        "can_retry": row.status == "failed" and why_not_approve(row, username, permissions, approver_names) is None,
        "can_reconnect": row.status == "done" and row.auto and bool(row.agent_id) and APPROVE in permissions,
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
        "can_cancel": row.status in CANCELLABLE and (mine or APPROVE in permissions),
        "can_record": (row.status == "approved" and not row.auto) or row.status in ("failed", "done"),
    }


def page(db: Session, username: str, permissions: set[str]) -> dict:
    names = approvers(db)
    rows = db.execute(select(ResponseAction).order_by(ResponseAction.id.desc()).limit(SHOWN)).scalars().all()
    plans = {r.id: plan(db, r) for r in rows if r.status in ("pending", "failed")}
    ready, why = isolation_ready(db)
    return {
        "automatic": ready,       # Cyber Sentinel isolates through SentinelOne itself; everything else is by hand
        "automatic_why": why, "auto_window_minutes": int(AUTO_WINDOW.total_seconds() // 60),
        "can_request": REQUEST in permissions, "can_approve": APPROVE in permissions,
        "approvers": len(names), "expiry_hours": int(EXPIRY.total_seconds() // 3600),
        "actions": [{"key": a.key, "label": a.label, "system": a.system, "target_label": a.target_label,
                     "about": a.about, "by_hand": a.by_hand, "undo": a.undo} for a in ACTIONS.values()],
        "rows": [as_dict(r, username, permissions, names, plans.get(r.id)) for r in rows],
    }
