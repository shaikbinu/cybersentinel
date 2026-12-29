"""Incidents: list, detail, triage (status, assignee, the analyst's decision and its reason) and notes. The detail
shows what every alert actually recorded and why its rule fired. Every change is audited."""

from datetime import UTC, datetime
from typing import Literal

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import Session

from .. import (
    ai_risk,
    alert_facts,
    audit,
    causes,
    escalation,
    evidence,
    incidents,
    investigation,
    playbooks,
    review,
    rulebook,
    scoring,
)
from ..connectors import m365
from ..db import _sessionmaker, get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Alert, Incident, IncidentAlert, IncidentNote, User
from ..schemas import DropAuditIn, EscalationPolicyIn, IncidentNoteIn, IncidentOut, IncidentPatch

router = APIRouter(prefix="/incidents", tags=["incidents"])

_SEV_ORDER = case(incidents.SEVERITY_RANK, value=Incident.severity, else_=0)
# combined risk: the higher of the rule risk and the AI score (GREATEST skips NULLs; neither known sorts last)
_RISK = func.coalesce(func.greatest(Incident.verdict_score, Incident.ai_score), -1)


def risk(i: Incident) -> int | None:
    known = [v for v in (i.verdict_score, i.ai_score) if v is not None]
    return max(known) if known else None


def _out(i: Incident, pol: dict | None = None) -> IncidentOut:
    o = IncidentOut.model_validate(i, from_attributes=True)
    o.risk = risk(i)
    if pol is not None and i.status in incidents.OPEN:
        o.escalation_due_at = escalation.due(i, pol)
    return o


def _get(db: Session, iid: int) -> Incident:
    inc = db.get(Incident, iid)
    if inc is None:
        raise Problem(404, "Incident not found")
    return inc


def _audit(db: Session, request: Request, p: Principal, action: str, iid: int, details: dict) -> None:
    audit.record(db, action, actor_id=p.user.id, actor=p.user.username, object_type="incident", object_id=str(iid),
                 ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None), details=details)


# What a person must look at now: the Fast path and Alert lanes, and anything the score engine has not placed yet.
# The Queue lane (working hours) and the Drop lane stay on their own tabs.
# A critical incident is never left for working hours, whatever lane its score gave it.
_ATTENTION = or_(Incident.lane.in_(("fast", "alert")), Incident.lane.is_(None),
                 and_(Incident.lane == "queue", Incident.severity == "critical"))
# A vulnerability is planned patching work, not an incident to work through: it has its own tab.
_NOT_PATCH = or_(Incident.verdict.is_(None), Incident.verdict != "patch")
# Incidents explained by one root cause are listed under their issue (GET /incidents/issues), not one by one.
_UNGROUPED = Incident.cause.is_(None)


@router.get("", response_model=list[IncidentOut])
def list_incidents(state: Literal["open", "closed", "all"] = "open",
                   severity: Literal["critical", "high", "medium", "low"] | None = None,
                   queue: Literal["attention", "needs_action", "patch", "handled", "proposals", "all"] = "all",
                   lane: Literal["fast", "alert", "queue", "drop"] | None = None,
                   cause: str | None = Query(None, max_length=48),
                   limit: int = Query(100, ge=1, le=500),
                   p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    q = select(Incident)
    if lane:
        q = q.where(Incident.lane == lane)
    if cause:
        q = q.where(Incident.cause == cause, Incident.handled_auto.is_(False))
    elif queue in ("attention", "needs_action"):
        q = q.where(_UNGROUPED)
    if queue == "proposals":
        q = q.where(Incident.ai_proposal_state == "pending")
    elif cause:
        pass
    elif queue == "attention":
        q = q.where(Incident.handled_auto.is_(False), _ATTENTION)
    elif queue == "patch":
        q = q.where(Incident.handled_auto.is_(False), Incident.verdict == "patch")
    elif queue == "needs_action":
        q = q.where(Incident.handled_auto.is_(False), _NOT_PATCH)
    elif queue == "handled":
        q = q.where(Incident.handled_auto.is_(True))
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
    pol = escalation.policy(db)
    return [_out(i, pol) for i in db.execute(q.limit(limit)).scalars()]


@router.get("/queue")
def queue_counts(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """How many open incidents need action, how many were handled automatically (and by which verdict), and how
    many have an AI proposal waiting for a person."""
    rows = db.execute(select(Incident.handled_auto, Incident.verdict, func.count()).where(
        Incident.status.in_(incidents.OPEN)).group_by(Incident.handled_auto, Incident.verdict)).all()
    proposals = db.execute(select(func.count()).select_from(Incident).where(
        Incident.status.in_(incidents.OPEN), Incident.ai_proposal_state == "pending")).scalar_one()
    attention = db.execute(select(func.count()).select_from(Incident).where(
        Incident.status.in_(incidents.OPEN), Incident.handled_auto.is_(False), _ATTENTION, _UNGROUPED)).scalar_one()
    grouped = db.execute(select(Incident.cause, func.count()).where(
        Incident.status.in_(incidents.OPEN), Incident.handled_auto.is_(False), Incident.cause.is_not(None))
        .group_by(Incident.cause)).all()
    n_grouped, n_issues = sum(n for _, n in grouped), len(grouped)
    # an issue counts once, however many incidents it explains; "incidents_open" keeps the plain number
    return {"needs_action": sum(n for h, v, n in rows if not h and v != "patch") - n_grouped + n_issues,
            "incidents_open": sum(n for h, v, n in rows if not h and v != "patch"),
            "issues": n_issues, "grouped": n_grouped,
            "patch": sum(n for h, v, n in rows if not h and v == "patch"),
            "handled": sum(n for h, _, n in rows if h), "proposals": proposals, "attention": attention + n_issues,
            "verdicts": {f"{'handled' if h else 'open'}:{v or 'none'}": n for h, v, n in rows}}


@router.get("/issues")
def list_issues(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """Root causes: one weakness of the customer that explains several open incidents, with what to fix and how
    many incidents it explains. The incidents themselves stay open: GET /incidents?state=open&cause=<key>."""
    return {"issues": causes.issues(db, incidents.OPEN), "min_group": causes.MIN_GROUP}


@router.get("/lanes")
def lanes(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """Open incidents per lane, and the Drop lane check: how many were dropped in the last week, how the checks by
    a person went, and the next few to check."""
    d = scoring.drop_sample(db)
    return {**scoring.lane_counts(db), "labels": scoring.LANES,
            "drop_audit": {**d, "sample": [_out(i) for i in d["sample"]]},
            # the Claude review next to the score engine: how often the two agreed, and whether reviews are made
            "review": review.figures(db)}


@router.post("/{iid}/review", status_code=202, response_model=IncidentOut)
def request_review(iid: int, tasks: BackgroundTasks, p: Principal = Depends(require("incidents.write")),
                   db: Session = Depends(get_db)):
    """Ask for the Claude review of this incident now. The same conditions as the automatic review hold: the
    client switched it on, the incident is in the Alert or Fast path lane, and the daily number is not reached.
    The request is in the AI audit trail and the audit log before anything is sent."""
    inc = _get(db, iid)
    try:
        job = review.begin(db, inc, who=p.user.username, user_id=p.user.id, trigger="user")
    except review.NoReview as e:
        raise Problem(409, str(e)) from None
    db.commit()
    tasks.add_task(review.finish, _sessionmaker(), job)
    db.refresh(inc)
    return _out(inc)


@router.post("/{iid}/drop-audit", response_model=IncidentOut)
def drop_audit(iid: int, body: DropAuditIn, request: Request, p: Principal = Depends(require("incidents.write")),
               db: Session = Depends(get_db)):
    """A person checks an incident the score engine put in the Drop lane. Disagreeing puts it back on Needs action
    for good; agreeing changes nothing else."""
    inc = _get(db, iid)
    if inc.lane != "drop":
        raise Problem(409, "This incident is not in the Drop lane")
    if inc.drop_audit:
        raise Problem(409, f"Already checked by {inc.drop_audit_by}")
    score = inc.score
    scoring.record_drop_audit(db, inc, p.user.username, body.agree, body.note)
    _audit(db, request, p, "incident.drop_audit", iid,
           {"agree": body.agree, "score": score, "lane_after": inc.lane, "note": (body.note or "")[:300]})
    db.commit()
    db.refresh(inc)
    return _out(inc)


PROPOSAL_LABEL = {"close_benign": "close as resolved (benign)", "close_false_positive": "close as a false positive",
                  "escalate": "escalate for investigation"}


def _pending(db: Session, iid: int) -> Incident:
    inc = _get(db, iid)
    if inc.ai_proposal_state != "pending" or not inc.ai_proposal:
        raise Problem(409, "This incident has no open AI proposal")
    if inc.status not in incidents.OPEN:
        raise Problem(409, "The incident is already closed")
    return inc


@router.post("/{iid}/ai-proposal/accept", response_model=IncidentOut)
def accept_ai_proposal(iid: int, request: Request, p: Principal = Depends(require("incidents.write")),
                       db: Session = Depends(get_db)):
    """A person accepts the AI's proposal: only now is anything changed, in their name, and audited."""
    inc = _pending(db, iid)
    now = datetime.now(UTC)
    kind, reason, before = inc.ai_proposal, (inc.ai_proposal_reason or "").strip(), inc.status
    who = p.user.username
    if kind in ai_risk.CLOSE:
        inc.status, inc.closed_at = ai_risk.CLOSE[kind], now
        inc.disposition, inc.disposition_by = ai_risk.CLOSE_DECISION[kind], who
        inc.resolution = f"{reason or 'Closed on the AI proposal'} (AI proposal accepted by {who})"[:1000]
        text = f"Status: {before} → {inc.status}. {inc.resolution}"
    else:   # escalate
        inc.status, inc.assignee, inc.handled_auto, inc.handled_reason = "investigating", who, False, None
        text = f"Status: {before} → investigating, assigned to {who} (AI proposal to escalate accepted). {reason}"
    db.add(IncidentNote(incident_id=iid, author=who, kind="status", ts=now, text=text[:4000]))
    inc.ai_proposal_state, inc.ai_proposal_by, inc.ai_proposal_at, inc.updated_at = "accepted", who, now, now
    _audit(db, request, p, "incident.ai_proposal_accept", iid,
           {"proposal": kind, "reason": reason[:300], "status": [before, inc.status], "ai_score": inc.ai_score,
            "ai_model": inc.ai_model})
    db.commit()
    db.refresh(inc)
    return _out(inc)


@router.post("/{iid}/ai-proposal/reject", response_model=IncidentOut)
def reject_ai_proposal(iid: int, request: Request, p: Principal = Depends(require("incidents.write")),
                       db: Session = Depends(get_db)):
    """A person rejects the proposal: nothing changes, and the AI does not propose that again for this incident."""
    inc = _pending(db, iid)
    now = datetime.now(UTC)
    kind = inc.ai_proposal
    inc.ai_proposal_rejected = sorted({*(inc.ai_proposal_rejected or []), kind})
    inc.ai_proposal_state, inc.ai_proposal_by = "rejected", p.user.username
    inc.ai_proposal_at, inc.updated_at = now, now
    db.add(IncidentNote(incident_id=iid, author=p.user.username, kind="system", ts=now,
                        text=f"Rejected the AI proposal to {PROPOSAL_LABEL.get(kind, kind)}."))
    _audit(db, request, p, "incident.ai_proposal_reject", iid,
           {"proposal": kind, "reason": (inc.ai_proposal_reason or "")[:300], "ai_score": inc.ai_score})
    db.commit()
    db.refresh(inc)
    return _out(inc)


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


def _policy_out(pol: dict) -> dict:
    return {"enabled": pol["enabled"], **pol["minutes"], "updated_at": pol.get("updated_at"),
            "levels": escalation.LEVELS}


@router.get("/escalation")
def get_escalation_policy(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """Escalation timers: minutes per severity before an incident nobody picked up is escalated (0 = no timer)."""
    return _policy_out(escalation.policy(db))


@router.put("/escalation")
def set_escalation_policy(body: EscalationPolicyIn, request: Request,
                          p: Principal = Depends(require("detections.manage")), db: Session = Depends(get_db)):
    minutes = {s: getattr(body, s) for s in escalation.SEVERITIES}
    old, new = escalation.save(db, body.enabled, minutes, p.user.id)
    if old != new:
        audit.record(db, "incident.escalation_policy", actor_id=p.user.id, actor=p.user.username,
                     object_type="setting", object_id=escalation.KEY, ip=client_ip(request),
                     trace_id=getattr(request.state, "trace_id", None), details={"from": old, "to": new})
    db.commit()
    return _policy_out(escalation.policy(db))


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
        "incident": _out(inc, escalation.policy(db)),
        "review_state": review.incident_state(db, inc),
        "playbooks": playbooks.for_incident(db, iid),
        "evidence": m365.evidence(list(alerts)),
        "about": rulebook.about(inc.code),
        "facts": _facts(list(alerts)),
        "alerts": [{"id": a.id, "ts": a.ts, "severity": a.severity, "level": a.level, "rule_id": a.rule_id,
                    "rule": a.rule_description, "agent": a.agent_name, "src_ip": a.src_ip, "mitre": a.mitre_ids,
                    "tactics": a.mitre_tactics, "location": a.location, "source": a.source,
                    "detail": alert_facts.describe(a)} for a in alerts],
        "earlier": alert_facts.earlier_decisions(db, inc),
        "decisions": [{"key": k, "label": label, "meaning": meaning}
                      for k, (_, label, meaning) in alert_facts.DISPOSITIONS.items()],
        "notes": [{"id": n.id, "ts": n.ts, "author": n.author, "kind": n.kind, "text": n.text} for n in notes],
    }


@router.get("/{iid}/investigation")
def get_investigation(iid: int, p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """The automatic investigation: who is involved, everything they did across all sources 24 hours either side,
    attack-chain patterns and the checklist for this kind of incident. Computed live, read-only."""
    return investigation.investigate(db, _get(db, iid))


@router.get("/{iid}/evidence")
def get_evidence(iid: int, p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """The evidence pack: the incident's alerts and what the collectors stored about the same computers around
    them, as one list of dated facts, what each collector reported, and the process tree. Read-only."""
    return evidence.pack(db, _get(db, iid))


@router.post("/{iid}/evidence/collect", status_code=202)
def collect_evidence(iid: int, request: Request, p: Principal = Depends(require("incidents.write")),
                     db: Session = Depends(get_db)):
    """Ask the Wazuh connector to read the events around this incident (again). The API itself never contacts
    Wazuh: the connector collects on its next pass. Audited."""
    inc = _get(db, iid)
    if not evidence.wazuh_connected(db, inc):
        raise Problem(409, "Wazuh is not connected for this client")
    evidence.request(db, inc, p.user.username)
    _audit(db, request, p, "incident.evidence_collect", iid, {"collector": evidence.WAZUH})
    db.commit()
    return evidence.pack(db, inc)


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
    resolution = (body.resolution or "").strip()
    if body.disposition and body.disposition != inc.disposition:
        # the analyst's decision closes the incident: what it was, and why they say so
        status, label, _ = alert_facts.DISPOSITIONS[body.disposition]
        if len(resolution) < 5:
            raise Problem(400, "Say why you decided this (at least 5 characters)")
        changes["decision"] = [inc.disposition, body.disposition]
        if status != inc.status:
            changes["status"] = [inc.status, status]
        db.add(IncidentNote(incident_id=iid, author=p.user.username, kind="status", ts=now,
                            text=f"Decision: {label}. {resolution}"[:4000]))
        inc.status, inc.resolution, inc.closed_at = status, resolution, inc.closed_at or now
        inc.disposition, inc.disposition_by = body.disposition, p.user.username
    elif not body.disposition and body.status and body.status != inc.status:
        closing = body.status in incidents.CLOSED
        if closing and len(resolution) < 5:
            raise Problem(400, "Say how the incident was resolved (at least 5 characters)")
        changes["status"] = [inc.status, body.status]
        text = f"Status: {inc.status} → {body.status}" + (f". {resolution}" if resolution else "")
        db.add(IncidentNote(incident_id=iid, author=p.user.username, kind="status", ts=now, text=text[:4000]))
        inc.status = body.status
        inc.closed_at = now if closing else None
        # closing as a false positive is itself a decision; reopening withdraws the decision
        fp = body.status == "false_positive"
        inc.disposition, inc.disposition_by = ("false_positive", p.user.username) if fp else (None, None)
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
