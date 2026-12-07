"""Incidents: list, detail, triage (status, assignee, resolution) and notes. Every change is audited."""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from .. import audit, incidents, playbooks, rulebook
from ..connectors import m365
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Alert, Incident, IncidentAlert, IncidentNote, User
from ..schemas import IncidentNoteIn, IncidentOut, IncidentPatch

router = APIRouter(prefix="/incidents", tags=["incidents"])

_SEV_ORDER = case(incidents.SEVERITY_RANK, value=Incident.severity, else_=0)
# combined risk: the higher of the rule risk and the AI score (GREATEST skips NULLs; neither known sorts last)
_RISK = func.coalesce(func.greatest(Incident.verdict_score, Incident.ai_score), -1)


def risk(i: Incident) -> int | None:
    known = [v for v in (i.verdict_score, i.ai_score) if v is not None]
    return max(known) if known else None


def _out(i: Incident) -> IncidentOut:
    o = IncidentOut.model_validate(i, from_attributes=True)
    o.risk = risk(i)
    return o


def _get(db: Session, iid: int) -> Incident:
    inc = db.get(Incident, iid)
    if inc is None:
        raise Problem(404, "Incident not found")
    return inc


def _audit(db: Session, request: Request, p: Principal, action: str, iid: int, details: dict) -> None:
    audit.record(db, action, actor_id=p.user.id, actor=p.user.username, object_type="incident", object_id=str(iid),
                 ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None), details=details)


@router.get("", response_model=list[IncidentOut])
def list_incidents(state: Literal["open", "closed", "all"] = "open",
                   severity: Literal["critical", "high", "medium", "low"] | None = None,
                   queue: Literal["needs_action", "handled", "all"] = "all",
                   limit: int = Query(100, ge=1, le=500),
                   p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    q = select(Incident)
    if queue != "all":
        q = q.where(Incident.handled_auto.is_(queue == "handled"))
    if state == "open":
        q = q.where(Incident.status.in_(incidents.OPEN))
    elif state == "closed":
        q = q.where(Incident.status.in_(incidents.CLOSED))
    if severity:
        q = q.where(Incident.severity == severity)
    if state == "open":
        q = q.order_by(_RISK.desc(), _SEV_ORDER.desc(), Incident.last_seen.desc())
    else:
        q = q.order_by(Incident.last_seen.desc())
    return [_out(i) for i in db.execute(q.limit(limit)).scalars()]


@router.get("/queue")
def queue_counts(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """How many open incidents need action and how many were handled automatically, and by which verdict."""
    from sqlalchemy import func
    rows = db.execute(select(Incident.handled_auto, Incident.verdict, func.count()).where(
        Incident.status.in_(incidents.OPEN)).group_by(Incident.handled_auto, Incident.verdict)).all()
    return {"needs_action": sum(n for h, _, n in rows if not h), "handled": sum(n for h, _, n in rows if h),
            "verdicts": {f"{'handled' if h else 'open'}:{v or 'none'}": n for h, v, n in rows}}


@router.post("/{iid}/needs-action", response_model=IncidentOut)
def move_to_needs_action(iid: int, request: Request, p: Principal = Depends(require("incidents.write")),
                         db: Session = Depends(get_db)):
    """A person disagrees with an automatic handling: back on the queue, and never handled automatically again."""
    inc = _get(db, iid)
    now = datetime.now(UTC)
    inc.handled_auto, inc.handled_override, inc.updated_at = False, True, now
    db.add(IncidentNote(incident_id=inc.id, author=p.user.username, kind="system", ts=now,
                        text="Moved back to Needs action; it will not be handled automatically again."))
    _audit(db, request, p, "incident.needs_action", iid, {"previous_reason": (inc.handled_reason or "")[:300]})
    db.commit()
    return _out(inc)


@router.get("/rules")
def incident_rules(p: Principal = Depends(require("incidents.read"))):
    """The policy that opens incidents, for display in the console."""
    from ..config import get_settings
    return {"min_level": get_settings().incident_min_level, "correlation": incidents.CORRELATION_RULES}


def _facts(alerts: list) -> dict:
    """Plain evidence from an incident's alerts for the Evidence panel: hosts, addresses, countries, rules."""
    from collections import Counter
    countries = Counter(str((a.raw or {}).get("country") or (a.raw or {}).get("srccountry"))
                        for a in alerts if (a.raw or {}).get("country") or (a.raw or {}).get("srccountry"))
    return {"first": min((a.ts for a in alerts), default=None), "last": max((a.ts for a in alerts), default=None),
            "hosts": sorted({a.agent_name for a in alerts if a.agent_name})[:20],
            "addresses": [ip for ip, _ in Counter(a.src_ip for a in alerts if a.src_ip).most_common(50)],
            "countries": [c for c, _ in countries.most_common(20)],
            "rules": [{"rule": r, "count": n} for r, n in Counter(a.rule_description for a in alerts).most_common(8)]}


@router.get("/{iid}")
def get_incident(iid: int, p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    inc = _get(db, iid)
    alerts = db.execute(select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                        .where(IncidentAlert.incident_id == iid).order_by(Alert.ts.desc()).limit(200)).scalars().all()
    notes = db.execute(select(IncidentNote).where(IncidentNote.incident_id == iid)
                       .order_by(IncidentNote.ts, IncidentNote.id)).scalars()
    return {
        "incident": _out(inc),
        "playbooks": playbooks.for_incident(db, iid),
        "evidence": m365.evidence(list(alerts)),
        "about": rulebook.about(inc.code),
        "facts": _facts(list(alerts)),
        "alerts": [{"id": a.id, "ts": a.ts, "severity": a.severity, "level": a.level, "rule_id": a.rule_id,
                    "rule": a.rule_description, "agent": a.agent_name, "src_ip": a.src_ip, "mitre": a.mitre_ids,
                    "tactics": a.mitre_tactics, "location": a.location} for a in alerts],
        "notes": [{"id": n.id, "ts": n.ts, "author": n.author, "kind": n.kind, "text": n.text} for n in notes],
    }


@router.patch("/{iid}", response_model=IncidentOut)
def update_incident(iid: int, body: IncidentPatch, request: Request,
                    p: Principal = Depends(require("incidents.write")), db: Session = Depends(get_db)):
    inc = _get(db, iid)
    now = datetime.now(UTC)
    changes: dict = {}
    fields = body.model_fields_set
    if "assignee" in fields:
        who = (body.assignee or "").strip().lower() or None
        if who and db.execute(select(User.id).where(User.username == who, User.disabled.is_(False))).first() is None:
            raise Problem(400, "No active user with that username")
        if who != inc.assignee:
            changes["assignee"] = [inc.assignee, who]
            db.add(IncidentNote(incident_id=iid, author=p.user.username, kind="assign", ts=now,
                                text=f"Assigned to {who}" if who else "Unassigned"))
            inc.assignee = who
    if body.status and body.status != inc.status:
        closing = body.status in incidents.CLOSED
        resolution = (body.resolution or "").strip()
        if closing and len(resolution) < 5:
            raise Problem(400, "Say how the incident was resolved (at least 5 characters)")
        changes["status"] = [inc.status, body.status]
        text = f"Status: {inc.status} → {body.status}" + (f". {resolution}" if resolution else "")
        db.add(IncidentNote(incident_id=iid, author=p.user.username, kind="status", ts=now, text=text[:4000]))
        inc.status = body.status
        inc.closed_at = now if closing else None
        if closing:
            inc.resolution = resolution
    if changes:
        inc.updated_at = now
        _audit(db, request, p, "incident.update", iid, changes)
        db.commit()
        db.refresh(inc)
    return _out(inc)


@router.post("/{iid}/notes", status_code=201)
def add_note(iid: int, body: IncidentNoteIn, request: Request, p: Principal = Depends(require("incidents.write")),
             db: Session = Depends(get_db)):
    inc = _get(db, iid)
    now = datetime.now(UTC)
    note = IncidentNote(incident_id=iid, author=p.user.username, kind="note", ts=now, text=body.text.strip())
    db.add(note)
    inc.updated_at = now
    db.flush()
    _audit(db, request, p, "incident.note", iid, {"note_id": note.id, "length": len(note.text)})
    db.commit()
    return {"id": note.id, "ts": note.ts, "author": note.author, "kind": note.kind, "text": note.text}
