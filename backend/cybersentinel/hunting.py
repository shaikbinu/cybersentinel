# ruff: noqa: E501  (hunt descriptions)
"""Threat Hunting: hypothesis-led, read-only searches over the alerts Cyber Sentinel already stores (events.alerts:
Wazuh, Sysmon, FortiGate, SentinelOne, Clear NDR and Microsoft 365 detections), plus a free search with filters.

A hunt never changes anything and never reaches outside the platform. Every run is written to the audit log with the
hunt and its filters. Results are capped (MAX_ROWS) and only list fields already shown on the Alerts page.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from .models import Alert, Indicator

MAX_ROWS = 500
MAX_DAYS = 90


@dataclass(frozen=True)
class Hunt:
    key: str
    title: str
    hypothesis: str
    mitre: tuple[str, ...]
    next_steps: str
    run: Callable[[Session, datetime], list[dict]]


def _row(a: Alert, note: str = "") -> dict:
    return {"id": a.id, "ts": a.ts, "source": a.source, "severity": a.severity, "level": a.level, "rule_id": a.rule_id,
            "rule": a.rule_description, "agent": a.agent_name, "src_ip": a.src_ip, "mitre": a.mitre_ids or [],
            "note": note}


def _alerts(db: Session, since: datetime, *cond) -> list[dict]:
    rows = db.execute(select(Alert).where(Alert.ts >= since, *cond).order_by(Alert.ts.desc()).limit(MAX_ROWS)).scalars()
    return [_row(a) for a in rows]


def _mitre(*ids: str):
    """Any of these ATT&CK techniques, sub-techniques included (T1003 also matches T1003.001)."""
    return or_(*[func.array_to_string(Alert.mitre_ids, ",").like(f"%{i}%") for i in ids])


def _text(*words: str):
    return or_(*[Alert.rule_description.ilike(f"%{w}%") for w in words])


def credential_access(db: Session, since: datetime) -> list[dict]:
    return _alerts(db, since, or_(_mitre("T1003", "T1555", "T1558", "T1552"), _text("lsass", "mimikatz", "credential dump", "kerberoast")))


def encoded_powershell(db: Session, since: datetime) -> list[dict]:
    return _alerts(db, since, or_(_mitre("T1059.001", "T1027"), _text("encoded", "powershell -e", "base64", "obfuscat")))


def persistence(db: Session, since: datetime) -> list[dict]:
    return _alerts(db, since, or_(_mitre("T1547", "T1053", "T1543", "T1546", "T1136", "T1098"),
                                  _text("run key", "scheduled task", "new service", "service installed", "user account created", "added to group")))


def lateral_movement(db: Session, since: datetime) -> list[dict]:
    """One internal or external address reaching three or more of our computers."""
    spread = (select(Alert.src_ip, func.count(func.distinct(Alert.agent_name)).label("hosts"))
              .where(Alert.ts >= since, Alert.src_ip.is_not(None), Alert.agent_name.is_not(None))
              .group_by(Alert.src_ip).having(func.count(func.distinct(Alert.agent_name)) >= 3).subquery())
    hosts = dict(db.execute(select(spread.c.src_ip, spread.c.hosts)).all())
    mitre = _alerts(db, since, or_(_mitre("T1021", "T1570", "T1550"), _text("psexec", "remote service", "wmi", "pass the hash")))
    out = [dict(r, note=f"{hosts[r['src_ip']]} computers from this address") if r["src_ip"] in hosts else r for r in mitre]
    seen = {r["id"] for r in out}
    if hosts:
        for a in db.execute(select(Alert).where(Alert.ts >= since, Alert.src_ip.in_(list(hosts)))
                            .order_by(Alert.ts.desc()).limit(MAX_ROWS)).scalars():
            if a.id not in seen and len(out) < MAX_ROWS:
                out.append(_row(a, f"{hosts[a.src_ip]} computers from this address"))
    return sorted(out, key=lambda r: r["ts"], reverse=True)[:MAX_ROWS]


def brute_force_then_success(db: Session, since: datetime) -> list[dict]:
    """Addresses with five or more failed logins followed by a successful one."""
    fail = or_(Alert.rule_groups.any("authentication_failed"), Alert.rule_groups.any("authentication_failures"),
               _text("failed login", "authentication failed", "logon failure", "failed password"))
    ok = or_(Alert.rule_groups.any("authentication_success"), _text("successful login", "logon success", "login success"))
    failed = dict(db.execute(select(Alert.src_ip, func.count()).where(Alert.ts >= since, Alert.src_ip.is_not(None), fail)
                             .group_by(Alert.src_ip).having(func.count() >= 5)).all())
    if not failed:
        return []
    rows = db.execute(select(Alert).where(Alert.ts >= since, Alert.src_ip.in_(list(failed)), ok)
                      .order_by(Alert.ts.desc()).limit(MAX_ROWS)).scalars()
    return [_row(a, f"after {failed[a.src_ip]} failed logins from this address") for a in rows]


def known_bad(db: Session, since: datetime) -> list[dict]:
    """Alerts whose source address is on an imported threat-intelligence list."""
    bad = select(Indicator.value).where(Indicator.kind == "ip")
    return _alerts(db, since, Alert.src_ip.in_(bad))


def rare_rules(db: Session, since: datetime) -> list[dict]:
    """Rules that fired on only one computer and at most three times: often the first sign of something new."""
    rare = (select(Alert.rule_id).where(Alert.ts >= since, Alert.agent_name.is_not(None)).group_by(Alert.rule_id)
            .having(and_(func.count(func.distinct(Alert.agent_name)) == 1, func.count() <= 3)))
    return _alerts(db, since, Alert.rule_id.in_(rare), Alert.level >= 5)


def off_hours_admin(db: Session, since: datetime) -> list[dict]:
    """Privileged activity outside the working hours and days set on the Settings page, in the console's time zone."""
    from . import orgsettings
    from .config import get_settings
    org = orgsettings.get(db)
    local = func.timezone(get_settings().display_timezone or "UTC", Alert.ts)
    hour, day = func.extract("hour", local), func.extract("isodow", local)
    outside = or_(hour < org["work_start"], hour >= org["work_end"], ~day.in_(org["work_days"]))
    return _alerts(db, since, outside, or_(_mitre("T1078", "T1098", "T1136"),
                                           _text("administrator", "admin", "privilege", "sudo", "domain admins")))


def exfiltration(db: Session, since: datetime) -> list[dict]:
    return _alerts(db, since, or_(_mitre("T1041", "T1048", "T1567", "T1071"),
                                  _text("exfiltrat", "large upload", "dns tunnel", "beacon", "c2", "command and control")))


HUNTS: tuple[Hunt, ...] = (
    Hunt("credential_access", "Credential theft", "An attacker on one computer is trying to read passwords or Kerberos tickets (LSASS access, Mimikatz, Kerberoasting).",
         ("T1003", "T1555", "T1558"), "Check who was signed in to the computer, reset their passwords and look for the same account signing in elsewhere.", credential_access),
    Hunt("encoded_powershell", "Encoded or hidden PowerShell", "Malware and attackers hide commands in encoded PowerShell so they are not read by people or simple filters.",
         ("T1059.001", "T1027"), "Decode the command in the alert details, find the parent process and check the computer with the EDR.", encoded_powershell),
    Hunt("persistence", "New persistence", "After getting in, attackers add run keys, scheduled tasks, services or accounts to come back after a restart.",
         ("T1547", "T1053", "T1543", "T1136"), "Confirm each new task, service or account with its owner; remove what nobody recognises.", persistence),
    Hunt("lateral_movement", "Lateral movement", "One address reaching many of our computers, or remote-execution tools (PsExec, WMI, pass-the-hash), points to an attacker moving inside.",
         ("T1021", "T1570", "T1550"), "Identify the address: an admin tool server is expected, a user's PC is not. Check the accounts used.", lateral_movement),
    Hunt("brute_force_success", "Password guessing that worked", "Many failed logins from one address followed by a success means a password may have been guessed.",
         ("T1110",), "Reset the account's password, check MFA and look at what the account did after the successful login.", brute_force_then_success),
    Hunt("known_bad", "Known-bad addresses", "Traffic to or from addresses on threat-intelligence blocklists, even when the alert itself was low.",
         ("T1071",), "Look up the address on Threat Intelligence and check whether the connection was blocked.", known_bad),
    Hunt("rare_rules", "Rare detections", "A rule that fired once on one computer is often the first sign of something new, and easy to miss among noise.",
         (), "Read each one: expected one-off admin work, or something to investigate.", rare_rules),
    Hunt("off_hours_admin", "Admin activity out of hours", "Privileged activity outside working hours and days (set on the Settings page) is unusual for most teams.",
         ("T1078",), "Ask the account owner; if nobody did it, treat the account as compromised.", off_hours_admin),
    Hunt("exfiltration", "Data leaving or command and control", "Large uploads, DNS tunnelling or regular beaconing can mean data theft or remote control.",
         ("T1041", "T1048", "T1567"), "Find the computer and process behind the traffic and check the destination on Threat Intelligence.", exfiltration),
)
BY_KEY = {h.key: h for h in HUNTS}


def since(days: int, now: datetime | None = None) -> datetime:
    return (now or datetime.now(UTC)) - timedelta(days=max(1, min(MAX_DAYS, days)))


def search(db: Session, start: datetime, *, text: str = "", agent: str = "", src_ip: str = "", rule_id: str = "",
           mitre: str = "", min_level: int = 0, source: str = "") -> list[dict]:
    cond = []
    if text:
        cond.append(or_(Alert.rule_description.ilike(f"%{text}%"), Alert.location.ilike(f"%{text}%")))
    if agent:
        cond.append(Alert.agent_name.ilike(f"%{agent}%"))
    if src_ip:
        cond.append(Alert.src_ip.like(f"{src_ip}%"))
    if rule_id:
        cond.append(Alert.rule_id == rule_id)
    if mitre:
        cond.append(_mitre(mitre.upper()))
    if min_level:
        cond.append(Alert.level >= min_level)
    if source:
        cond.append(Alert.source == source)
    return _alerts(db, start, *cond)
