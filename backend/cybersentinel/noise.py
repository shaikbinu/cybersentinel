"""Alert noise control: which stored alerts are suppressed, and what is noisiest.

A suppression matches an alert when every field it sets matches (rule id, agent name, rule group). Matching is done
at query time, so adding or removing a suppression takes effect immediately for past alerts too, and suppressed
alerts are never deleted: the console shows how many were suppressed and by which rule.

Policy (conservative): an alert tagged with a MITRE ATT&CK technique, or in one of the protected rule groups
(authentication abuse, malware, integrity monitoring, rootkit checks, IDS and similar; see
`CS_NOISE_PROTECTED_GROUPS`), is never suppressed, even when a suppression entry matches it.

Categories: "noise" (hidden), "agent_health" (shown under Host and agent health), "operational" (routine system
and application errors, shown under Operational events).
"""

from datetime import datetime

from sqlalchemy import ColumnElement, and_, exists, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session
from sqlalchemy.types import Text

from .config import get_settings
from .models import Alert
from .models import AlertSuppression as S

# Messages in which an agent reports on itself (its file integrity database is full), whatever rule group they carry.
# They are host and agent health for the administrators, never a security event, so the protected groups (syscheck)
# do not keep them in the SOC stream. Matched on the description, which is the same on every Wazuh version.
HEALTH_MESSAGES = r"^The maximum limit of (files|registry keys|registry values) monitored has been reached"


def health_message() -> ColumnElement[bool]:
    return Alert.rule_description.op("~*")(HEALTH_MESSAGES)


def _matches(category: str | None = None) -> ColumnElement[bool]:
    cond = and_(
        S.source == Alert.source,
        or_(S.rule_id.is_(None), S.rule_id == Alert.rule_id),
        or_(S.agent_name.is_(None), S.agent_name == Alert.agent_name),
        or_(S.rule_group.is_(None), S.rule_group == func.any(Alert.rule_groups)),
    )
    if category:
        cond = and_(cond, S.category == category)
    return exists(select(S.id).where(cond))


def protected_groups() -> list[str]:
    return [g.strip() for g in get_settings().noise_protected_groups.split(",") if g.strip()]


def protected() -> ColumnElement[bool]:
    """Security-relevant alerts that no suppression may hide."""
    return or_(func.coalesce(func.cardinality(Alert.mitre_ids), 0) > 0,
               Alert.rule_groups.overlap(literal(protected_groups(), ARRAY(Text))))


def suppressed() -> ColumnElement[bool]:
    return or_(and_(_matches(), ~protected()), health_message())


def visible() -> ColumnElement[bool]:
    return ~suppressed()


def in_category(category: str) -> ColumnElement[bool]:
    cond = and_(_matches(category), ~protected())
    return or_(cond, health_message()) if category == "agent_health" else cond


def agent_health() -> ColumnElement[bool]:
    return in_category("agent_health")


def suppressed_count(db: Session, since: datetime) -> int:
    return db.execute(select(func.count()).select_from(Alert).where(Alert.ts >= since, suppressed())).scalar_one()


def top_rules(db: Session, since: datetime, limit: int = 15) -> list[dict]:
    is_sup = suppressed().label("suppressed")
    rows = db.execute(
        select(Alert.rule_id, func.max(Alert.rule_description), func.max(Alert.level), is_sup,
               func.count().label("n"), func.count(func.distinct(Alert.agent_name)), Alert.source)
        .where(Alert.ts >= since).group_by(Alert.source, Alert.rule_id, is_sup).order_by(func.count().desc())
        .limit(limit)).all()
    return [{"rule_id": r[0], "description": r[1], "level": r[2], "suppressed": bool(r[3]), "count": r[4],
             "agents": r[5], "source": r[6]} for r in rows]


def top_agents(db: Session, since: datetime, limit: int = 15) -> list[dict]:
    is_sup = suppressed()
    rows = db.execute(
        select(Alert.agent_name, func.count().label("n"),
               func.count().filter(is_sup), func.count(func.distinct(Alert.rule_id)))
        .where(Alert.ts >= since, Alert.agent_name.is_not(None)).group_by(Alert.agent_name)
        .order_by(func.count().desc()).limit(limit)).all()
    return [{"agent": r[0], "count": r[1], "suppressed": r[2], "rules": r[3]} for r in rows]


def agent_health_issues(db: Session, since: datetime) -> list[dict]:
    return category_issues(db, since, "agent_health")


def category_issues(db: Session, since: datetime, category: str) -> list[dict]:
    rows = db.execute(
        select(Alert.agent_name, Alert.rule_id, func.max(Alert.rule_description), func.count(), func.max(Alert.ts))
        .where(Alert.ts >= since, in_category(category)).group_by(Alert.agent_name, Alert.rule_id)
        .order_by(func.count().desc()).limit(50)).all()
    return [{"agent": r[0], "rule_id": r[1], "description": r[2], "count": r[3], "last": r[4]} for r in rows]
