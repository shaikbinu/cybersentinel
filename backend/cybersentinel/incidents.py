"""Incident creation (module 3).

Policy agreed with SB on 4 Dec 2026: an incident is opened automatically only for

- a single alert at or above `CS_INCIDENT_MIN_LEVEL` (default 12), or
- a correlation rule below (several alerts that together point at an attack).

Suppressed alerts (see noise.py) never open or join an incident. Each run looks at the last few hours of alerts, so
it is safe to run repeatedly: an alert joins at most one incident, and repeats of the same finding join the open
incident with the same key (same rule and host) instead of opening a new one, for up to 24 hours.
"""

import logging
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from . import audit, noise
from .config import get_settings
from .models import Alert, Incident, IncidentAlert, IncidentNote

log = logging.getLogger("cybersentinel.incidents")

OPEN = ("new", "acknowledged", "investigating")
CLOSED = ("resolved", "false_positive")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
AUTH_GROUPS = ("authentication_failed", "authentication_failures", "invalid_login", "brute_force")
MERGE_WINDOW = timedelta(hours=24)
SOURCE_LABELS = {"wazuh": "Wazuh", "fortigate": "FortiGate", "clear_ndr": "Clear NDR", "sentinelone": "SentinelOne"}


@dataclass
class Finding:
    rule: str
    key: str
    title: str
    severity: str
    summary: str
    alerts: list[Alert] = field(default_factory=list)
    agent_name: str | None = None
    src_ip: str | None = None


def _severity(level: int) -> str:
    from .connectors.wazuh import severity_for
    return severity_for(level)


def _high_level(alerts: list[Alert], min_level: int) -> Iterable[Finding]:
    groups: dict[tuple, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.level >= min_level:
            groups[(a.rule_id, a.agent_name)].append(a)
    for (rule_id, agent), rows in groups.items():
        top = max(rows, key=lambda a: a.level)
        yield Finding(
            rule="high_level", key=f"high_level:{rule_id}:{agent}", severity=_severity(top.level),
            title=f"{top.rule_description} on {agent or 'unknown host'}",
            summary=f"{SOURCE_LABELS.get(top.source, top.source)} rule {rule_id} at level {top.level} "
                    f"(opens an incident on its own at level {min_level}+).",
            alerts=rows, agent_name=agent, src_ip=top.src_ip)


def _password_spray(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """One source address failing to sign in on 3 or more hosts within 30 minutes."""
    since = now - timedelta(minutes=30)
    by_ip: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.src_ip and a.ts >= since and set(a.rule_groups) & set(AUTH_GROUPS):
            by_ip[a.src_ip].append(a)
    for ip, rows in by_ip.items():
        hosts = sorted({a.agent_name for a in rows if a.agent_name})
        if len(hosts) >= 3:
            yield Finding(
                rule="password_spray", key=f"password_spray:{ip}", severity="high", src_ip=ip,
                title=f"Sign-in failures from {ip} on {len(hosts)} hosts",
                summary=f"Correlation: authentication failures from one address on {', '.join(hosts[:8])} "
                        "within 30 minutes (possible password spraying or brute force).", alerts=rows)


def _attack_chain(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """Three or more different MITRE ATT&CK tactics on one host within an hour."""
    since = now - timedelta(hours=1)
    by_host: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.agent_name and a.ts >= since and a.mitre_tactics:
            by_host[a.agent_name].append(a)
    for host, rows in by_host.items():
        tactics = sorted({t for a in rows for t in a.mitre_tactics})
        if len(tactics) >= 3:
            yield Finding(
                rule="attack_chain", key=f"attack_chain:{host}", agent_name=host,
                severity="critical" if len(tactics) >= 4 else "high",
                title=f"Several attack stages on {host}",
                summary=f"Correlation: {len(tactics)} ATT&CK tactics within an hour ({', '.join(tactics)}).",
                alerts=rows)


def _spread(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """The same level 10+ rule on 3 or more hosts within 30 minutes."""
    since = now - timedelta(minutes=30)
    by_rule: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.level >= 10 and a.ts >= since:
            by_rule[a.rule_id].append(a)
    for rule_id, rows in by_rule.items():
        hosts = sorted({a.agent_name for a in rows if a.agent_name})
        if len(hosts) >= 3:
            yield Finding(
                rule="spread", key=f"spread:{rule_id}", severity="high",
                title=f"{rows[0].rule_description} on {len(hosts)} hosts",
                summary=f"Correlation: {SOURCE_LABELS.get(rows[0].source, rows[0].source)} rule {rule_id} fired on "
                        f"{', '.join(hosts[:8])} within 30 minutes.",
                alerts=rows)


def _known_bad_ip(alerts: list[Alert], matcher) -> Iterable[Finding]:
    """An alert whose source address is on a known-bad indicator list (any level that was copied, 7+)."""
    if not matcher:
        return
    by_ip: dict[str, list[Alert]] = defaultdict(list)
    hits = {}
    for a in alerts:
        ind = matcher.match(a.src_ip)
        if ind:
            by_ip[a.src_ip].append(a)
            hits[a.src_ip] = ind
    for ip, rows in by_ip.items():
        ind = hits[ip]
        hosts = sorted({a.agent_name for a in rows if a.agent_name})
        names = getattr(matcher, "names", {})
        yield Finding(
            rule="known_bad_ip", key=f"known_bad_ip:{ip}", severity=ind.severity, src_ip=ip,
            agent_name=hosts[0] if len(hosts) == 1 else None,
            title=f"Known malicious address {ip} seen on {', '.join(hosts[:3]) or 'the network'}",
            summary=f"Threat intelligence: {ip} is listed by {names.get(ind.source, ind.source)} "
                    f"({ind.description}). {len(rows)} alert(s) on {len(hosts)} host(s).",
            alerts=rows)


CORRELATION_RULES = {
    "known_bad_ip": "An alert from an address on a known-bad list (abuse.ch, Spamhaus, MISP, added feeds)",
    "password_spray": "Sign-in failures from one address on 3+ hosts within 30 minutes",
    "attack_chain": "3+ different ATT&CK tactics on one host within an hour",
    "spread": "The same level 10+ rule on 3+ hosts within 30 minutes",
}


def findings(alerts: list[Alert], now: datetime, matcher=None) -> list[Finding]:
    s = get_settings()
    out = list(_known_bad_ip(alerts, matcher))  # first, so a listed address gets its own incident
    out += list(_high_level(alerts, s.incident_min_level))
    for rule in (_password_spray, _attack_chain, _spread):
        out += list(rule(alerts, now))
    return out


def _apply(db: Session, f: Finding, now: datetime) -> tuple[Incident | None, bool]:
    ids = [a.id for a in f.alerts]
    linked = set(db.execute(select(IncidentAlert.alert_id).where(IncidentAlert.alert_id.in_(ids))).scalars())
    fresh = [a for a in f.alerts if a.id not in linked]
    if not fresh:
        return None, False
    inc = db.execute(select(Incident).where(Incident.dedup_key == f.key, Incident.status.in_(OPEN),
                                            Incident.last_seen >= now - MERGE_WINDOW)
                     .order_by(Incident.id.desc()).limit(1)).scalars().first()
    created = inc is None
    if created:
        inc = Incident(title=f.title[:300], severity=f.severity, status="new", rule=f.rule, dedup_key=f.key[:300],
                       summary=f.summary[:1000], agent_name=f.agent_name, src_ip=f.src_ip, mitre_ids=[],
                       alert_count=0, first_seen=min(a.ts for a in fresh), last_seen=max(a.ts for a in fresh),
                       created_by="system", created_at=now, updated_at=now)
        db.add(inc)
        db.flush()
    elif SEVERITY_RANK[f.severity] > SEVERITY_RANK[inc.severity]:
        inc.severity = f.severity
    db.execute(insert(IncidentAlert).values([{"incident_id": inc.id, "alert_id": a.id} for a in fresh])
               .on_conflict_do_nothing())
    inc.alert_count = db.execute(select(func.count()).select_from(IncidentAlert)
                                 .where(IncidentAlert.incident_id == inc.id)).scalar_one()
    inc.first_seen = min(inc.first_seen, *(a.ts for a in fresh))
    inc.last_seen = max(inc.last_seen, *(a.ts for a in fresh))
    inc.mitre_ids = sorted(set(inc.mitre_ids or []) | {m for a in fresh for m in a.mitre_ids})[:20]
    inc.updated_at = now
    if created:
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now,
                            text=f"Opened automatically: {f.summary}"[:4000]))
        audit.record(db, "incident.create", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"rule": f.rule, "severity": f.severity, "alerts": len(fresh)})
    return inc, created


def run(db: Session, now: datetime | None = None) -> dict:
    """Evaluate the recent alert window and open or extend incidents. Commits."""
    now = now or datetime.now(UTC)
    since = now - timedelta(hours=max(1, get_settings().incident_lookback_hours))
    alerts = list(db.execute(select(Alert).where(and_(Alert.ts >= since, noise.visible()))
                             .order_by(Alert.ts)).scalars())
    opened = extended = 0
    from .intel import Matcher
    for f in findings(alerts, now, Matcher.load(db)):
        inc, created = _apply(db, f, now)
        if inc is not None:
            opened += created
            extended += not created
    db.commit()
    if opened or extended:
        log.info("incidents: %d opened, %d extended", opened, extended)
    return {"opened": opened, "extended": extended, "alerts_checked": len(alerts)}


def open_count(db: Session) -> int:
    return db.execute(select(func.count()).select_from(Incident).where(Incident.status.in_(OPEN))).scalar_one()
