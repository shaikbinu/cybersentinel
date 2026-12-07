"""SOC activity report: what the security operations did over a period (7 to 90 days). Incidents opened and
closed, time to resolve, verdicts, the rules, assets, addresses and ATT&CK techniques behind them, and a daily
trend. Built from the incident and alert tables only; nothing leaves the platform."""

from collections import Counter
from datetime import UTC, date, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .incidents import CLOSED, OPEN, SEVERITY_RANK
from .models import Alert, Incident

PERIODS = (7, 30, 90)
MAX_ROWS = 20000     # incidents read for one report
LIST_MAX = 50        # incidents listed in the report itself
TOP = 10
SEVERITIES = ("critical", "high", "medium", "low")


def _closed_at(i: Incident) -> datetime | None:
    if i.status not in CLOSED:
        return None
    return i.closed_at or i.updated_at


def _hours(i: Incident) -> float | None:
    end = _closed_at(i)
    if end is None or i.created_at is None or end < i.created_at:
        return None
    return (end - i.created_at).total_seconds() / 3600


def _median(xs: list[float]) -> float | None:
    if not xs:
        return None
    s = sorted(xs)
    m = len(s) // 2
    return s[m] if len(s) % 2 else (s[m - 1] + s[m]) / 2


def _top(c: Counter, n: int = TOP) -> list[dict]:
    return [{"name": k, "count": v} for k, v in c.most_common(n)]


def build(db: Session, days: int, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    since = now - timedelta(days=days)

    opened = db.execute(select(Incident).where(Incident.created_at >= since)
                        .order_by(Incident.created_at.desc()).limit(MAX_ROWS)).scalars().all()
    # Closed in the period, whenever they were opened (closed_at may be empty on older rows: updated_at then).
    closed = db.execute(select(Incident).where(
        Incident.status.in_(CLOSED), func.coalesce(Incident.closed_at, Incident.updated_at) >= since)
        .limit(MAX_ROWS)).scalars().all()
    open_now = db.execute(select(func.count()).select_from(Incident).where(
        Incident.status.in_(OPEN), Incident.handled_auto.is_(False))).scalar_one()
    alerts = db.execute(select(func.count()).select_from(Alert).where(Alert.ts >= since)).scalar_one()

    hours = [h for h in (_hours(i) for i in closed) if h is not None]
    sev = Counter(i.severity for i in opened)
    rules: Counter = Counter()
    example: dict[str, str] = {}
    for i in opened:
        key = i.code or i.rule
        rules[key] += 1
        example.setdefault(key, i.title)
    assets = Counter(a for i in opened if (a := i.subject or i.agent_name))
    addresses = Counter(i.src_ip for i in opened if i.src_ip)
    mitre = Counter(t for i in opened for t in (i.mitre_ids or []))
    verdicts = Counter(i.verdict or "none" for i in opened)

    first_day = since.date()
    span = [first_day + timedelta(days=d) for d in range((now.date() - first_day).days + 1)]
    per_open = Counter(i.created_at.astimezone(UTC).date() for i in opened if i.created_at)
    per_closed = Counter(c.astimezone(UTC).date() for i in closed if (c := _closed_at(i)))

    def day(d: date) -> str:
        return d.isoformat()

    def rank(i: Incident) -> tuple[int, float]:
        return -SEVERITY_RANK.get(i.severity, 0), -(i.created_at.timestamp() if i.created_at else 0)

    listed = sorted(opened, key=rank)
    return {
        "generated_at": now, "days": days, "since": since, "until": now,
        "totals": {
            "alerts": alerts, "opened": len(opened), "closed": len(closed), "open_now": open_now,
            "opened_still_open": sum(1 for i in opened if i.status in OPEN),
            "handled_auto": sum(1 for i in opened if i.handled_auto),
            "false_positive": sum(1 for i in closed if i.status == "false_positive"),
            "mean_hours_to_close": round(sum(hours) / len(hours), 1) if hours else None,
            "median_hours_to_close": round(_median(hours), 1) if hours else None,
            "truncated": len(opened) >= MAX_ROWS or len(closed) >= MAX_ROWS,
        },
        "severity": {s: sev.get(s, 0) for s in SEVERITIES},
        "verdicts": dict(verdicts.most_common()),
        "rules": [{"code": k, "title": example[k], "count": v} for k, v in rules.most_common(TOP)],
        "assets": _top(assets),
        "addresses": _top(addresses),
        "mitre": _top(mitre),
        "daily": [{"day": day(d), "opened": per_open.get(d, 0), "closed": per_closed.get(d, 0)} for d in span],
        "incidents": [{"id": i.id, "code": i.code, "title": i.title, "severity": i.severity, "status": i.status,
                       "verdict": i.verdict, "subject": i.subject or i.agent_name, "created_at": i.created_at,
                       "closed_at": _closed_at(i), "resolution": i.resolution} for i in listed[:LIST_MAX]],
        "more": max(0, len(listed) - LIST_MAX),
    }
