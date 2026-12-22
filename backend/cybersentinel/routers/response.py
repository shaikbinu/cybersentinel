"""Response page: ask for a containment action, approve or reject it, record that it was carried out or undone
(response.py). Nothing here talks to a protected system: an approved isolation that Cyber Sentinel carries out itself
is picked up by the SentinelOne connector. Every call that changes a request is audited."""

from datetime import UTC, datetime
from typing import Annotated

from fastapi import APIRouter, Depends, Request
from pydantic import Field, StringConstraints
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, response
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Incident, ResponseAction
from ..schemas import In
from ..security import decrypt_totp_secret, verify_totp

router = APIRouter(prefix="/response", tags=["response"])
ANY = (response.REQUEST, response.APPROVE)

Reason = Annotated[str, StringConstraints(strip_whitespace=True, min_length=10, max_length=1000)]
Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=5, max_length=1000)]
ShortNote = Annotated[str, StringConstraints(strip_whitespace=True, max_length=500)]


class RequestIn(In):
    action: str = Field(min_length=1, max_length=32)
    target: str = Field(min_length=1, max_length=256)
    reason: Reason
    incident_id: int | None = Field(default=None, ge=1)


class ApproveIn(In):
    code: str = Field(min_length=6, max_length=8)
    note: ShortNote = ""


class RejectIn(In):
    note: Note


class CancelIn(In):
    note: ShortNote = ""


class RecordIn(In):
    note: Note


def _audit(db: Session, request: Request, p: Principal, action: str, row: ResponseAction, details: dict,
           outcome: str = "success") -> None:
    audit.record(db, action, outcome=outcome, actor_id=p.user.id, actor=p.user.username,
                 object_type="response_action", object_id=str(row.id), ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None),
                 details={"action": row.action, "target": row.target, "system": row.system, **details})


def _page(db: Session, p: Principal) -> dict:
    return response.page(db, p.user.username, p.permissions)


def _open(db: Session, action_id: int) -> ResponseAction:
    """The request, locked for this transaction, after overdue requests were expired."""
    if response.sweep(db, datetime.now(UTC)):
        db.commit()
    row = db.execute(select(ResponseAction).where(ResponseAction.id == action_id).with_for_update()
                     ).scalar_one_or_none()
    if row is None:
        raise Problem(404, "Unknown response request")
    return row


def _expect(row: ResponseAction, *states: str) -> None:
    if row.status not in states:
        raise Problem(409, f"This request is {row.status}; it cannot be changed this way")


@router.get("")
def list_actions(p: Principal = Depends(require(*ANY)), db: Session = Depends(get_db)):
    if response.sweep(db, datetime.now(UTC)):
        db.commit()
    return _page(db, p)


@router.post("")
def request_action(body: RequestIn, request: Request, p: Principal = Depends(require(response.REQUEST)),
                   db: Session = Depends(get_db)):
    """Ask for a containment action. Nothing happens until someone approves it."""
    a = response.ACTIONS.get(body.action)
    if a is None:
        raise Problem(400, "Unknown action")
    try:
        target = response.clean_target(a, body.target)
    except ValueError as e:
        raise Problem(400, str(e)) from None
    if body.incident_id is not None and db.get(Incident, body.incident_id) is None:
        raise Problem(400, f"There is no incident {body.incident_id}")
    now = datetime.now(UTC)
    if response.sweep(db, now):
        db.commit()
    same = response.open_duplicate(db, a.key, target)
    if same is not None:
        raise Problem(409, f"Request {same.id} already asks for this and is {same.status}")
    row = ResponseAction(action=a.key, system=a.system, target=target, reason=body.reason,
                         incident_id=body.incident_id, status="pending", requested_by=p.user.username,
                         expires_at=now + response.EXPIRY)
    db.add(row)
    db.flush()
    _audit(db, request, p, "response.requested", row, {"reason": body.reason, "incident_id": body.incident_id})
    db.commit()
    return _page(db, p)


@router.post("/{action_id}/approve")
def approve_action(action_id: int, body: ApproveIn, request: Request,
                   p: Principal = Depends(require(response.APPROVE)), db: Session = Depends(get_db)):
    """Approve a waiting request: a fresh authentication code, and not the requester when anyone else can approve."""
    row = _open(db, action_id)
    _expect(row, "pending")
    u = p.user
    why = response.why_not_approve(row, u.username, p.permissions, response.approvers(db))
    if why:
        _audit(db, request, p, "response.approve", row, {"reason": why}, outcome="denied")
        db.commit()
        raise Problem(409, why)
    step = verify_totp(decrypt_totp_secret(u.totp_secret_enc, str(u.id)), body.code, u.totp_last_step) \
        if u.totp_secret_enc else None
    if step is None:
        _audit(db, request, p, "response.approve", row, {"reason": "invalid MFA code"}, outcome="failure")
        db.commit()
        raise Problem(401, "Invalid authentication code")
    u.totp_last_step = step                     # the code cannot be used again
    _approve(db, request, p, row, body.note, "response.approved")
    db.commit()
    return _page(db, p)


def _fresh_code(db: Session, request: Request, p: Principal, row: ResponseAction, code: str, action: str) -> None:
    u = p.user
    step = verify_totp(decrypt_totp_secret(u.totp_secret_enc, str(u.id)), code, u.totp_last_step) \
        if u.totp_secret_enc else None
    if step is None:
        _audit(db, request, p, action, row, {"reason": "invalid MFA code"}, outcome="failure")
        db.commit()
        raise Problem(401, "Invalid authentication code")
    u.totp_last_step = step


def _approve(db: Session, request: Request, p: Principal, row: ResponseAction, note: str, action: str) -> None:
    """Mark the request approved and fix how it is carried out: by Cyber Sentinel when that is possible now."""
    now = datetime.now(UTC)
    how = response.plan(db, row, now)
    row.status, row.decided_by, row.decided_at = "approved", p.user.username, now
    row.decision_note = note or None
    row.self_approved = row.requested_by == p.user.username
    row.auto, row.agent_id, row.error = how["auto"], how["agent_id"], None
    _audit(db, request, p, action, row, {
        "mfa": True, "requested_by": row.requested_by, "self_approved": row.self_approved,
        "carried_out": "by Cyber Sentinel through SentinelOne" if row.auto else "by hand",
        "agent_id": row.agent_id, "by_hand_because": how["why"] or None})


@router.post("/{action_id}/retry")
def retry_action(action_id: int, body: ApproveIn, request: Request,
                 p: Principal = Depends(require(response.APPROVE)), db: Session = Depends(get_db)):
    """Approve again a request whose automatic attempt failed: the same rules as the first approval."""
    row = _open(db, action_id)
    _expect(row, "failed")
    why = response.why_not_approve(row, p.user.username, p.permissions, response.approvers(db))
    if why:
        _audit(db, request, p, "response.retry", row, {"reason": why}, outcome="denied")
        db.commit()
        raise Problem(409, why)
    _fresh_code(db, request, p, row, body.code, "response.retry")
    _approve(db, request, p, row, body.note, "response.retried")
    db.commit()
    return _page(db, p)


@router.post("/{action_id}/reconnect")
def reconnect_action(action_id: int, body: ApproveIn, request: Request,
                     p: Principal = Depends(require(response.APPROVE)), db: Session = Depends(get_db)):
    """Undo an isolation Cyber Sentinel carried out: an approver with a fresh code; the connector reconnects it."""
    row = _open(db, action_id)
    _expect(row, "done")
    if not row.auto or not row.agent_id:
        raise Problem(409, "This action was carried out by hand: undo it by hand and record that")
    ok, why = response.isolation_ready(db)
    if not ok:
        raise Problem(409, f"Cyber Sentinel cannot reconnect it: {why}. Reconnect it in SentinelOne and record that")
    _fresh_code(db, request, p, row, body.code, "response.reconnect")
    row.status, row.undo_requested_by, row.undo_requested_at = "undoing", p.user.username, datetime.now(UTC)
    row.undone_note, row.error = body.note or None, None
    _audit(db, request, p, "response.reconnect_approved", row, {"mfa": True, "agent_id": row.agent_id,
                                                                "note": body.note})
    db.commit()
    return _page(db, p)


@router.post("/{action_id}/reject")
def reject_action(action_id: int, body: RejectIn, request: Request,
                  p: Principal = Depends(require(response.APPROVE)), db: Session = Depends(get_db)):
    row = _open(db, action_id)
    _expect(row, "pending")
    row.status, row.decided_by, row.decided_at = "rejected", p.user.username, datetime.now(UTC)
    row.decision_note = body.note
    _audit(db, request, p, "response.rejected", row, {"requested_by": row.requested_by, "note": body.note})
    db.commit()
    return _page(db, p)


@router.post("/{action_id}/cancel")
def cancel_action(action_id: int, body: CancelIn, request: Request, p: Principal = Depends(require(*ANY)),
                  db: Session = Depends(get_db)):
    """Withdraw a request that is waiting or approved but not carried out: its requester, or an approver."""
    row = _open(db, action_id)
    _expect(row, *response.CANCELLABLE)
    if row.requested_by != p.user.username and response.APPROVE not in p.permissions:
        raise Problem(403, "Only the requester or an approver can withdraw this request")
    was = row.status
    row.status, row.closed_by, row.closed_at = "cancelled", p.user.username, datetime.now(UTC)
    row.closed_note = body.note or None
    _audit(db, request, p, "response.cancelled", row, {"was": was, "note": body.note})
    db.commit()
    return _page(db, p)


@router.post("/{action_id}/done")
def record_done(action_id: int, body: RecordIn, request: Request, p: Principal = Depends(require(*ANY)),
                db: Session = Depends(get_db)):
    """Record that an approved action was carried out by hand, and what exactly was done."""
    row = _open(db, action_id)
    _expect(row, "approved", "failed")
    if row.status == "approved" and row.auto:
        raise Problem(409, "Cyber Sentinel is carrying this out; it shows as carried out or failed within a minute")
    row.auto, row.error = False, None           # done by hand: the undo is by hand as well
    row.status, row.done_by, row.done_at, row.done_note = "done", p.user.username, datetime.now(UTC), body.note
    _audit(db, request, p, "response.done", row, {"by": "hand", "approved_by": row.decided_by, "note": body.note})
    db.commit()
    return _page(db, p)


@router.post("/{action_id}/undone")
def record_undone(action_id: int, body: RecordIn, request: Request, p: Principal = Depends(require(*ANY)),
                  db: Session = Depends(get_db)):
    """Record that a carried-out action was undone."""
    row = _open(db, action_id)
    _expect(row, "done")
    row.status, row.undone_by, row.undone_at, row.undone_note = "undone", p.user.username, datetime.now(UTC), body.note
    _audit(db, request, p, "response.undone", row, {"by": "hand", "note": body.note})
    db.commit()
    return _page(db, p)
