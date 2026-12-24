"""Escalation timers: an open incident that nobody picks up in time is escalated.

"Picked up" means a person assigned an owner or moved it on from "new" (acknowledged, investigating, closed). If that
has not happened within the severity's timer (default: critical 15 minutes, high 60 minutes; medium and low off), the
incident is escalated once, and a second time at twice the timer: a timeline note, an audit record and a message to the
notification channels (notify.py). Escalation never changes the status, severity or owner, and never closes anything.
Incidents handled automatically (expected / false positive) are not escalated. The policy is kept in core.settings and
changed on the Incidents page (detections.manage, audited). The cs-intel worker runs the timers every minute.

Each customer can have its own policy: saved while working for one customer it is that customer's, saved while working
for all customers it is the platform's, which every customer without its own follows. The worker runs the timers for
one customer at a time, so the note and the audit record of an escalation belong to the incident's customer.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import audit
from .models import Incident, IncidentNote, Setting

KEY = "escalation"
SEVERITIES = ("critical", "high", "medium", "low")
DEFAULT_MINUTES = {"critical": 15, "high": 60, "medium": 0, "low": 0}
MAX_MINUTES = 1440
LEVELS = 2                       # first at the timer, again at twice the timer
WINDOW = timedelta(hours=24)     # a timer that ran out longer ago than this is not acted on (old backlog)


def policy(db: Session) -> dict:
    """The current policy: {"enabled": bool, "minutes": {severity: minutes, 0 = no timer}}."""
    value, updated_at = Setting.read(db, KEY)
    minutes = dict(DEFAULT_MINUTES)
    for s, m in (value.get("minutes") or {}).items():
        if s in minutes and isinstance(m, int) and 0 <= m <= MAX_MINUTES:
            minutes[s] = m
    return {"enabled": bool(value.get("enabled", True)), "minutes": minutes, "updated_at": updated_at}


def save(db: Session, enabled: bool, minutes: dict[str, int], user_id) -> tuple[dict, dict]:
    """Store a new policy; returns (old, new) without the timestamps. The caller audits and commits."""
    old = policy(db)
    new = {"enabled": bool(enabled), "minutes": {s: int(minutes.get(s, 0)) for s in SEVERITIES}}
    Setting.write(db, KEY, new, user_id)
    return {"enabled": old["enabled"], "minutes": old["minutes"]}, new


def picked_up(inc: Incident) -> bool:
    return inc.status != "new" or bool(inc.assignee)


def due(inc: Incident, pol: dict) -> datetime | None:
    """When the incident's next escalation is due; None when no timer runs for it."""
    m = pol["minutes"].get(inc.severity) or 0
    if (not pol["enabled"] or m <= 0 or picked_up(inc) or inc.handled_auto or inc.created_at is None
            or (inc.escalation_level or 0) >= LEVELS):
        return None
    return inc.created_at + timedelta(minutes=m * ((inc.escalation_level or 0) + 1))


def run(db: Session, now: datetime | None = None) -> list[int]:
    """Escalate the incidents whose timer ran out. Returns their ids."""
    now = now or datetime.now(UTC)
    pol = policy(db)
    longest = max(pol["minutes"].values())
    if not pol["enabled"] or longest <= 0:
        return []
    timed = [s for s, m in pol["minutes"].items() if m > 0]
    rows = db.execute(select(Incident).where(
        Incident.status == "new", Incident.assignee.is_(None), Incident.handled_auto.is_(False),
        Incident.escalation_level < LEVELS, Incident.severity.in_(timed),
        Incident.created_at >= now - WINDOW - timedelta(minutes=longest * LEVELS))
        .order_by(Incident.created_at).limit(200)).scalars().all()
    done = []
    for inc in rows:
        when = due(inc, pol)
        if when is None or when > now or now - when > WINDOW:
            continue
        inc.escalation_level = (inc.escalation_level or 0) + 1
        inc.escalated_at = now
        m = pol["minutes"][inc.severity] * inc.escalation_level
        text = (f"Escalated: not picked up within {m} minutes of opening ({inc.severity}). Assign an owner or change "
                f"the status." if inc.escalation_level == 1 else
                f"Escalated again: still not picked up {m} minutes after opening ({inc.severity}).")
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now, text=text))
        audit.record(db, "incident.escalated", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"level": inc.escalation_level, "minutes": m, "severity": inc.severity})
        done.append(inc.id)
    if done:
        db.commit()
    return done
