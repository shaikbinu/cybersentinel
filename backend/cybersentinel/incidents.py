"""Incident creation (module 3).

Policy agreed with SB on 4 Dec 2026: an incident is opened automatically only for

- a single alert at or above `CS_INCIDENT_MIN_LEVEL` (default 12), or
- a correlation rule below (several alerts that together point at an attack).

Suppressed alerts (see noise.py) never open or join an incident. Each run looks at the last few hours of alerts, so
it is safe to run repeatedly: an alert joins at most one incident, and repeats of the same finding join the open
incident with the same key (same rule and host) instead of opening a new one, for up to 24 hours.
"""

import ipaddress
import logging
from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, func, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from . import audit, noise
from .config import get_settings
from .models import Alert, ConnectorStatus, Incident, IncidentAlert, IncidentNote

log = logging.getLogger("cybersentinel.incidents")

OPEN = ("new", "acknowledged", "investigating")
CLOSED = ("resolved", "false_positive")
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
AUTH_GROUPS = ("authentication_failed", "authentication_failures", "invalid_login", "brute_force")
MERGE_WINDOW = timedelta(hours=24)
LONG_MERGE = {"m365_account": timedelta(days=7), "web_threat": timedelta(days=14)}
SOURCE_LABELS = {"wazuh": "Wazuh", "fortigate": "FortiGate", "clear_ndr": "Clear NDR", "sentinelone": "SentinelOne",
                 "m365": "Microsoft 365", "paloalto": "Palo Alto"}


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
    code: str | None = None
    subject: str | None = None


RULE_CODES = {"known_bad_ip": "NET-01", "web_threat": "NET-02", "lateral_movement": "NET-17",
              "password_spray": "EP-02", "attack_chain": "EP-03", "sysmon": "EP-13",
              "spread": "EP-04", "cloud_spray": "ID-04", "vpn_repeat": "NET-03"}
HIGH_LEVEL_CODES = {"wazuh": "EP-01", "sentinelone": "EP-05", "fortigate": "NET-03", "clear_ndr": "NET-04",
                    "m365": "ID-05", "paloalto": "NET-03"}


def code_subject(f: "Finding") -> tuple[str, str | None]:
    """The rule code and subject shown on the Alerts page for a finding."""
    if f.code:
        return f.code, f.subject
    if f.rule == "high_level":
        src = f.alerts[0].source if f.alerts else "wazuh"
        return HIGH_LEVEL_CODES.get(src, "EP-01"), f.subject or f.agent_name or f.src_ip
    if f.rule == "web_threat":
        return RULE_CODES[f.rule], f.subject or f.src_ip or f.agent_name
    if f.rule == "spread":
        return RULE_CODES[f.rule], f.subject or (f.alerts[0].rule_id if f.alerts else None)
    return RULE_CODES.get(f.rule, "EP-01"), f.subject or f.agent_name or f.src_ip


def _severity(level: int) -> str:
    from .connectors.wazuh import severity_for
    return severity_for(level)


EDR_MIN_LEVEL = 8      # SentinelOne alerts are level 8+ (high) by construction


def _actor(a: Alert) -> str | None:
    """The user an alert is about when its "host" is a service everybody shares: a VPN gateway, or a Microsoft 365
    tenant (sign-ins have their own rule per account). Without it every user's alerts of one rule went into a single
    incident under the service's name, where one person's answer settled everybody's question."""
    if a.rule_id == "fgt-vpn-login-ok" or (a.source == "m365" and "signin" not in (a.rule_groups or [])):
        return str((a.raw or {}).get("user") or "").strip()[:120] or None
    return None


def _high_level(alerts: list[Alert], min_level: int) -> Iterable[Finding]:
    groups: dict[tuple, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.level >= min_level:
            groups[(a.rule_id, a.agent_name, _actor(a))].append(a)
    for (rule_id, agent, who), rows in groups.items():
        top = max(rows, key=lambda a: a.level)
        yield Finding(
            rule="high_level", key=f"high_level:{rule_id}:{agent}" + (f":user:{who}" if who else ""),
            severity=_severity(top.level), title=f"{top.rule_description} on {agent or 'unknown host'}",
            summary=f"{SOURCE_LABELS.get(top.source, top.source)} rule {rule_id} at level {top.level} "
                    f"(opens an incident on its own at level {min_level}+)."
                    + (" One incident per user." if who else ""),
            alerts=rows, agent_name=agent, src_ip=top.src_ip, subject=who)


SYSMON_GROUP = "cybersentinel_sysmon"   # Cyber Sentinel ruleset on the Wazuh server (deploy/sysmon/wazuh)
SYSMON_MIN_LEVEL = 10


def is_sysmon(a: Alert) -> bool:
    return a.source == "wazuh" and SYSMON_GROUP in (a.rule_groups or [])


def _sysmon_program(a: Alert) -> str:
    """The program a Sysmon detection is about, from the Windows event data Wazuh stored."""
    ev = (((a.raw or {}).get("data") or {}).get("win") or {}).get("eventdata") or {}
    prog = str(ev.get("image") or ev.get("sourceImage") or "").replace("\\\\", "\\")
    cmd = " ".join(str(ev.get("commandLine") or "").split())
    name = prog.rsplit("\\", 1)[-1] if prog else ""
    return f"{name}: {cmd[:120]}" if name and cmd else name or cmd[:120]


def _sysmon(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """Cyber Sentinel Sysmon detections (level 10+): one incident per computer, whatever the detection."""
    by_host: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if is_sysmon(a) and a.level >= SYSMON_MIN_LEVEL and a.agent_name:
            by_host[a.agent_name].append(a)
    for host, rows in by_host.items():
        top = max(rows, key=lambda a: a.level)
        kinds = Counter(a.rule_description for a in rows).most_common(4)
        progs = [p for p in dict.fromkeys(_sysmon_program(a) for a in sorted(rows, key=lambda a: -a.level)) if p]
        title = (f"{top.rule_description} on {host}" if len(kinds) == 1
                 else f"Suspicious program activity on {host}: {len(kinds)} kinds")
        yield Finding(
            rule="sysmon", key=f"sysmon:{host}", severity=_severity(top.level), agent_name=host, code="EP-13",
            subject=host, title=title, alerts=rows,
            summary=f"Sysmon on {host}: " + "; ".join(f"{t} ({c}x)" for t, c in kinds)
                    + (". Program: " + " | ".join(progs[:3]) if progs else "") + ".")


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


# Suricata signatures that describe normal-but-notable traffic: findings per host (ndr_findings), never part of an
# attack chain on their own.
INFO_SIGNATURES = ("ET INFO", "ET DNS", "ET DYN_DNS", "ET POLICY", "GPL INFO", "ET USER_AGENTS", "ET HUNTING")
RESOLVERS: set[str] = set()     # internal DNS servers (domain controllers): they look up names for every client


def host_key(a: Alert) -> str | None:
    """The computer an alert is about. Endpoint sources name their agent; a network sensor (Clear NDR) names itself,
    so its alerts belong to the internal address involved, and never to a DNS server relaying a client's lookup."""
    if a.source != "clear_ndr":
        return a.agent_name
    raw = a.raw or {}
    src, dst = a.src_ip, str(raw.get("dest_ip") or "") or None
    if src and src in RESOLVERS and str(raw.get("app_proto") or "").lower() == "dns":
        return None
    if src and _private(src):
        return src
    if dst and _private(dst):
        return dst
    return None


def _informational(a: Alert) -> bool:
    return a.source == "clear_ndr" and (a.rule_description or "").upper().startswith(INFO_SIGNATURES)


# Signatures that point at an attacker moving between computers. Strong ones open an incident on their own; DLL or
# executable reads over SMB only when they reach 3+ computers other than the domain controllers (Group Policy and
# logon scripts read those from the DCs all day).
LATERAL_STRONG = ("powershell", "psexec", "remcom", "paexec", "wmiexec", "smbexec", "svcctl", "atsvc",
                  "remote service", "impacket", "mimikatz", "dcsync", "drsuapi")
LATERAL_WEAK = ("lateral movement", "executable file", "dll file", ".bat file")


def _lateral(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """Clear NDR: an internal computer pushing tools or commands to other internal computers over SMB/RPC (24 h)."""
    since = now - timedelta(hours=24)
    by_src: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.source != "clear_ndr" or a.ts < since:
            continue
        s = (a.rule_description or "").lower()
        dst = str((a.raw or {}).get("dest_ip") or "")
        strong_sig = any(k in s for k in LATERAL_STRONG)
        # A domain controller copies files to every computer all day, so that alone says nothing. Remote commands
        # from one are kept: a controller in an attacker's hands is the worst case, not an exception.
        if (strong_sig or any(k in s for k in LATERAL_WEAK)) and a.src_ip \
                and _private(a.src_ip) and _private(dst) and (strong_sig or a.src_ip not in RESOLVERS):
            by_src[a.src_ip].append(a)
    for src, rows in by_src.items():
        dsts = sorted({str((a.raw or {}).get("dest_ip")) for a in rows})
        strong = sorted({a.rule_description for a in rows if any(k in (a.rule_description or "").lower()
                                                                 for k in LATERAL_STRONG)})
        others = [d for d in dsts if d not in RESOLVERS]
        if not strong and len(others) < 3:
            continue
        sigs = Counter(a.rule_description for a in rows).most_common(4)
        yield Finding(
            rule="lateral_movement", key=f"lateral_movement:{src}", severity="high", src_ip=src, agent_name=src,
            code="NET-17", subject=src,
            title=f"Possible lateral movement from {src} to {', '.join(dsts[:3])}{'…' if len(dsts) > 3 else ''}",
            summary=f"Clear NDR saw {src} send tools or commands to {len(dsts)} internal computer(s) "
                    f"({', '.join(dsts[:6])}) in 24 hours: " + "; ".join(f"{t} ({c})" for t, c in sigs)
                    + (". Includes remote command execution (PowerShell, PsExec or service control)." if strong
                       else ". Program files copied to several computers.")
                    + (" The source is a DNS server or domain controller." if src in RESOLVERS else ""),
            alerts=rows)


def _attack_chain(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """Three or more different MITRE ATT&CK tactics on one host within an hour."""
    since = now - timedelta(hours=1)
    by_host: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        host = host_key(a)
        if host and a.ts >= since and a.mitre_tactics and not _informational(a):
            by_host[host].append(a)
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
        hosts = sorted({h for a in rows if (h := host_key(a))})
        if len(hosts) >= 3:
            yield Finding(
                rule="spread", key=f"spread:{rule_id}", severity="high",
                title=f"{rows[0].rule_description} on {len(hosts)} hosts",
                summary=f"Correlation: {SOURCE_LABELS.get(rows[0].source, rows[0].source)} rule {rule_id} fired on "
                        f"{', '.join(hosts[:8])} within 30 minutes.",
                alerts=rows)


# Firewall and NDR actions that mean the traffic did not get through (FortiGate log "action", Clear NDR alert action).
BLOCKED_ACTIONS = {"dropped", "blocked", "reset", "reset_client", "reset_server", "drop_session", "clear_session",
                   "block", "deny", "denied", "quarantined", "pass_session_blocked", "drop"}
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def _private(ip: str | None) -> bool:
    try:
        return any(ipaddress.ip_address(str(ip)) in n for n in _PRIVATE)
    except ValueError:
        return False


def blocked(a: Alert) -> bool:
    """True when the sensor says it stopped the traffic (FortiGate deny/drop, Clear NDR blocked)."""
    if "blocked" in (a.rule_groups or []):
        return True
    raw = a.raw or {}
    alert = raw.get("alert") if isinstance(raw.get("alert"), dict) else {}
    return str(raw.get("action") or alert.get("action") or "").lower() in BLOCKED_ACTIONS


def blocked_sql():
    """SQL form of blocked() for queries."""
    from sqlalchemy import literal, or_
    from sqlalchemy.dialects.postgresql import ARRAY
    from sqlalchemy.types import Text
    action = func.lower(func.coalesce(Alert.raw["action"].astext, Alert.raw["alert"]["action"].astext, ""))
    return or_(Alert.rule_groups.overlap(literal(["blocked"], ARRAY(Text))), action.in_(sorted(BLOCKED_ACTIONS)))


def _bad_hit(a: Alert, matcher) -> tuple[str, object, bool] | None:
    """(listed address, indicator, outbound) for an alert that involves a known-bad address, else None. Outbound: an
    internal host connecting to a listed address (destination of a FortiGate or Clear NDR alert)."""
    ind = matcher.match(a.src_ip)
    if ind:
        return a.src_ip, ind, False
    raw = a.raw or {}
    dst = raw.get("dstip") or raw.get("dest_ip")
    if isinstance(dst, str) and _private(a.src_ip):
        ind = matcher.match(dst)
        if ind:
            return dst, ind, True
    return None


def _asset(a: Alert) -> str:
    return a.agent_name or "network"


def _known_bad_ip(alerts: list[Alert], matcher) -> Iterable[Finding]:
    """Alerts involving an address on a known-bad indicator list: ONE incident per asset (agent, firewall or sensor)
    listing every address, not one per address. Internet scanners that the firewall blocked keep the incident at low
    severity; traffic that was allowed, or an internal host connecting out to a listed address, makes it high (or
    the indicator's own severity)."""
    if not matcher:
        return
    by_asset: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if _bad_hit(a, matcher):
            by_asset[_asset(a)].append(a)
    for asset, rows in by_asset.items():
        title, summary, severity, ip = describe_bad(rows, matcher, asset)
        yield Finding(rule="known_bad_ip", key=f"known_bad_ip:{asset}", severity=severity, src_ip=ip,
                      agent_name=None if asset == "network" else asset, title=title, summary=summary, alerts=rows)


def describe_bad(rows: list[Alert], matcher, asset: str) -> tuple[str, str, str, str | None]:
    """Title, summary, severity and (single) address for the known-bad alerts of one asset.

    Severity: low when the device blocked every connection; medium when listed addresses only failed to sign in
    (brute force on a VPN portal: an attempt, not a compromise); high (or the indicator's own severity) when a listed
    address signed in, got through in some other way, or an internal host connected out to one."""
    counts: Counter = Counter()
    listed: dict[str, object] = {}
    live: list[tuple[str, bool]] = []          # (address, outbound): not blocked and not a failed sign-in
    fails: Counter = Counter()
    successes: list[str] = []
    for a in rows:
        h = _bad_hit(a, matcher)
        if not h:
            continue
        ip, ind, outbound = h
        counts[ip] += 1
        listed[ip] = ind
        groups = set(a.rule_groups or [])
        if "authentication_success" in groups:
            successes.append(ip)
            live.append((ip, outbound))
        elif groups & set(AUTH_GROUPS):
            fails[ip] += 1
        elif outbound or not blocked(a):
            live.append((ip, outbound))
    names = getattr(matcher, "names", {})
    where = asset if asset != "network" else "the network"
    if live:
        severity = max((getattr(listed[ip], "severity", "high") for ip, _ in live),
                       key=lambda x: SEVERITY_RANK.get(x, 3))
        severity = severity if severity in SEVERITY_RANK else "high"
    else:
        severity = "medium" if fails else "low"
    n = len(counts)
    if n == 1:
        ip = next(iter(counts))
        title = f"Known malicious address {ip} seen on {where}"
    else:
        ip = None
        title = f"Known malicious addresses seen on {where} ({n} addresses)"
    if successes:
        title += ": successful login"
    elif not live:
        title += ": failed logins, none succeeded" if fails else ", all blocked"
    parts = []
    for addr, c in counts.most_common(12):
        ind = listed[addr]
        src = names.get(getattr(ind, "source", ""), getattr(ind, "source", ""))
        parts.append(f"{addr} ({c}, {src}: {getattr(ind, 'description', '')})" if n == 1 else f"{addr} ({c}, {src})")
    more = f" and {n - 12} more" if n > 12 else ""
    verdict = []
    if fails or successes:
        verdict.append(f"{sum(fails.values())} failed sign-in(s) from {len(fails)} listed address(es). "
                       + (f"SUCCESSFUL LOGIN from {', '.join(sorted(set(successes))[:5])}: treat the account as "
                          "compromised." if successes else "Successful logins from these addresses: none seen."))
    other = [x for x in live if x[0] not in successes]
    if other:
        out = sorted({a for a, o in other if o})
        verdict.append(f"{len(other)} other alert(s) were NOT blocked"
                       + (f"; internal hosts connected out to {', '.join(out[:5])}" if out else "")
                       + ": check these first.")
    if not live and not fails:
        verdict.append("The firewall or sensor blocked every one of these connections (typical internet scanning), "
                       "so this incident is low severity. It becomes high if a listed address gets through or an "
                       "internal host connects out to one.")
    summary = (f"Threat intelligence: {sum(counts.values())} alert(s) on {where} involve {n} address(es) on a "
               f"known-bad list: {'; '.join(parts)}{more}. {' '.join(verdict)}")
    return title, summary, severity, ip


def _cloud_spray(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """Microsoft 365 sign-in failures within 30 minutes: one address against 5+ different accounts (password
    spraying, high), or one account failing 10+ times from 3+ addresses (brute force on that account, medium).
    Account names stay out of titles (they may be attacker-chosen); they are in the alerts' data."""
    since = now - timedelta(minutes=30)
    rows = [a for a in alerts if a.source == "m365" and a.ts >= since
            and "authentication_failed" in (a.rule_groups or []) and (a.raw or {}).get("user")]
    by_ip: dict[str, list[Alert]] = defaultdict(list)
    by_user: dict[str, list[Alert]] = defaultdict(list)
    for a in rows:
        if a.src_ip:
            by_ip[a.src_ip].append(a)
        by_user[str(a.raw["user"]).lower()].append(a)
    for ip, rs in by_ip.items():
        users = {str(a.raw["user"]).lower() for a in rs}
        # The organisation's own shared address: users mistyping is normal there, so it takes many more accounts
        own = any("org_address" in (a.rule_groups or []) for a in rs)
        if len(users) >= (20 if own else 5):
            yield Finding(rule="cloud_spray", key=f"cloud_spray:{ip}", severity="high", src_ip=ip,
                          agent_name="Microsoft 365", title=f"Password spraying from {ip} against {len(users)} "
                                                            "Microsoft 365 accounts",
                          summary=f"Correlation: {len(rs)} failed sign-ins from {ip} for {len(users)} different "
                                  "accounts within 30 minutes. Check the M365 Security page for any successful "
                                  "sign-in from this address.", alerts=rs)
    for user, rs in by_user.items():
        ips = {a.src_ip for a in rs if a.src_ip}
        if len(rs) >= 10 and len(ips) >= 3:
            ref = external_ref(user)
            yield Finding(rule="cloud_spray", key=f"cloud_bruteforce:{ref}", severity="medium",
                          agent_name="Microsoft 365",
                          title=f"Brute force on one Microsoft 365 account from {len(ips)} addresses (ref {ref})",
                          summary=f"Correlation: {len(rs)} failed sign-ins for one account from {len(ips)} addresses "
                                  "within 30 minutes. The account is named in the alerts' data. Make sure it has MFA "
                                  "and check for a successful sign-in.", alerts=rs)


def _vpn_repeats(db: Session, now: datetime) -> Iterable[Finding]:
    """A user who gets in from an address and has failed there more than TYPO_MAX times in 24 hours since they last
    got in: a saved password that is no longer right, a locked account, or somebody at that address guessing it. One
    incident per user and address (medium). The colleagues who log in from the same address in the meantime are not
    held up by these failures (connectors.fortigate.mistyping), so this is where the failures are raised. A name that
    never got in from the address is not this rule's: a VPN portal is tried with such names all day. Failures that
    sit in a closed incident are answered: it takes more than TYPO_MAX new ones to open the next."""
    from .connectors import fortigate as fg
    fail = and_(Alert.source == fg.NAME, Alert.rule_id == "fgt-vpn-login-fail", Alert.src_ip.is_not(None),
                Alert.ts >= now - timedelta(hours=24), noise.visible())
    busy = select(Alert.src_ip).where(fail).group_by(Alert.src_ip).having(func.count() > fg.TYPO_MAX)
    ips = db.execute(select(Alert.src_ip).where(
        Alert.source == fg.NAME, Alert.rule_id.in_((fg.VPN_OK, fg.VPN_SEEN)), Alert.ts >= now - fg.SHARED_SPAN,
        Alert.src_ip.in_(busy)).distinct()).scalars().all()
    for ip in sorted(ips):
        last_in: dict[str, tuple[datetime, str]] = {}
        for ts, u in fg.vpn_logins(db, ip, now + timedelta(minutes=1), settled=False):     # newest first
            if fg.name_of(u):
                last_in.setdefault(fg.name_of(u), (ts, u.strip()))
        known = set(last_in)
        rows = db.execute(select(Alert).where(fail, Alert.src_ip == ip).order_by(Alert.ts)).scalars().all()
        answered = set(db.execute(
            select(IncidentAlert.alert_id).join(Incident, Incident.id == IncidentAlert.incident_id)
            .where(Incident.status.in_(CLOSED), IncidentAlert.alert_id.in_([a.id for a in rows]))).scalars())
        by_name: dict[str, list[Alert]] = defaultdict(list)
        for a in rows:
            n = fg.same_name(str((a.raw or {}).get("user") or ""), known)
            if n in known and a.ts > last_in[n][0] and a.id not in answered:
                by_name[n].append(a)
        for n, rs in by_name.items():
            if len(rs) <= fg.TYPO_MAX:
                continue
            who = last_in[n][1][:120]
            yield Finding(
                rule="vpn_repeat", key=f"vpn_repeat:{ip}:{n[:120]}", severity="medium", src_ip=ip, code="NET-03",
                agent_name=rs[-1].agent_name, subject=who, alerts=rs,
                title=f"Repeated failed VPN logins for {who} from {ip}",
                summary=f"Correlation: {len(rs)} failed SSL VPN logins with the name of {who} from {ip} in 24 hours, "
                        f"where this user got in before, and no successful login since. More than {fg.TYPO_MAX} is "
                        "more than a person mistyping: a saved password that is no longer right, a locked account, "
                        "or somebody at that address guessing this password.")


def m365_accounts(db: Session, now: datetime) -> Iterable[Finding]:
    """One incident per Microsoft 365 account per day when, within 24 hours, the account is under attempt (failures
    from 3+ outside addresses or 2+ countries, a smart lockout or an Entra block of a malicious address), when an
    emergency (never-use) account is used at all, or when a suspicious successful sign-in was flagged. Medium for
    attempts; high when a success followed or for an emergency account; critical when a flagged success is critical.
    Reads 24 hours from the database (the incident pass otherwise looks at the last two hours)."""
    from .connectors import m365
    rows = list(db.execute(select(Alert).where(
        Alert.source == "m365", Alert.ts >= now - timedelta(hours=24), Alert.rule_groups.any("signin"),
        Alert.rule_id != "m365-signin-old", noise.visible())).scalars())
    org = m365.org_addresses(db)
    st = ConnectorStatus.find(db, "m365")
    lst = ((((st.detail or {}) if st else {}).get("posture") or {}).get("mfa") or {}).get("users_without_mfa")
    no_mfa = set(lst) if isinstance(lst, list) else None
    by: dict[str, list[Alert]] = defaultdict(list)
    for a in rows:
        u = str((a.raw or {}).get("user") or "").lower()
        if u:
            by[u].append(a)
    for user, rs in by.items():
        fails = [a for a in rs if "authentication_failed" in (a.rule_groups or [])]
        oks = [a for a in rs if "authentication_success" in (a.rule_groups or []) and a.level >= 10]
        never = [a for a in rs if "never_use_account" in (a.rule_groups or [])
                 or "basis_neveruse" in (a.rule_groups or [])]
        why = m365.account_pattern([{"src_ip": a.src_ip, "country": (a.raw or {}).get("country"),
                                     "code": (a.raw or {}).get("errorCode"),
                                     "reason": (a.raw or {}).get("failureReason") or (a.raw or {}).get("reason"),
                                     "org": a.src_ip in org} for a in fails])
        if not (why or oks or never):
            continue
        ref = external_ref(user)
        top = max((a.level for a in oks), default=0)
        countries = sorted({str((a.raw or {}).get("country")) for a in fails if (a.raw or {}).get("country")})
        addrs = {a.src_ip for a in fails if a.src_ip}
        # A name nobody in the tenant has (every failure "account does not exist") was typed by the attacker: it
        # stays out of the title, in the alerts' data only.
        real = bool(oks or never) or any((a.raw or {}).get("errorCode") != 50034 for a in fails)
        who = user if real else "an account name that does not exist in the tenant"
        mfa = None if no_mfa is None else user not in no_mfa
        n_c = f"{len(countries)} countr{'y' if len(countries) == 1 else 'ies'}" if countries else "unknown countries"
        counts = (f"{len(fails)} failed sign-in{'s' if len(fails) != 1 else ''} from {len(addrs)} "
                  f"address{'es' if len(addrs) != 1 else ''} in {n_c} (24 h)")
        if never:
            n_ok = sum("authentication_success" in (a.rule_groups or []) for a in never)
            title = (f"Emergency account used: {who} - {len(never)} sign-in attempt(s), {n_ok} successful "
                     "(it should never sign in)")
            severity = "critical" if n_ok else "high"
        elif oks:
            b = ((oks[-1].raw or {}).get("basis") or [{}])[0].get("text") or oks[-1].rule_description
            what = b.replace("Microsoft 365 sign-in succeeded ", "").replace("Microsoft 365 sign-ins ", "")
            title = f"Suspicious sign-in to {who}: succeeded {what}"
            if what.startswith("for one account"):
                title = f"Suspicious sign-ins to {who}: {what.removeprefix('for one account ')}"
            severity = "critical" if top >= 12 else "high"
        else:
            blocked = sum(m365.malicious_block((a.raw or {}).get("errorCode"),
                                               (a.raw or {}).get("failureReason") or (a.raw or {}).get("reason"))
                          for a in fails)
            if len(addrs) >= 3 or len(countries) >= 2:
                lead = ("Account under attack has no MFA" if mfa is False else "Account under attack" if mfa is None
                        else "Account under attack (MFA registered)")
                title = f"{lead}: {who} - {counts}"
            elif blocked:
                title = (f"Microsoft blocked sign-ins to {who} from a malicious address: {blocked} attempt(s) "
                         f"from {', '.join(sorted(addrs)[:3])}")
            else:
                title = f"Outside sign-in attempts locked {who}: {counts}"
            severity = "high" if mfa is False and real else "medium"
        facts = [counts.removesuffix(" (24 h)") + (f" ({', '.join(countries[:8])})" if countries else "")]
        facts += why
        if mfa is not None and real:
            facts.append("MFA registered" if mfa else "no MFA registered")
        facts += [f"flagged success: {(a.raw or {}).get('basis', [{}])[0].get('text', a.rule_description)}"
                  for a in oks[:3]]
        if not oks:
            facts.append("no suspicious successful sign-in seen for this account")
        code = "ID-03" if never else "ID-02" if oks else "ID-01"
        yield Finding(rule="m365_account", key=f"m365_account:{ref}", severity=severity, code=code,
                      subject=user if real else "unknown account name",
                      agent_name="Microsoft 365", src_ip=(oks[-1].src_ip if oks else None), title=title,
                      summary="Correlation (24 hours, one account): " + "; ".join(facts) + ".",
                      alerts=sorted(rs, key=lambda a: a.ts))


def external_ref(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode()).hexdigest()[:8]


WEB_FILTERS = ("fortigate", "paloalto")
FIREWALLS = ("fortigate", "paloalto")
NEAR_MIN_LEVEL = 10    # below the level that opens an incident on its own, but not something to leave unread


def _near_threshold(alerts: list[Alert], min_level: int) -> list[Alert]:
    """Alerts just under the level that opens an incident by itself which still need a person, because nothing else
    would ever raise them: a change to a Microsoft 365 tenant (application consent or credentials, Conditional
    Access, MFA switched off, an inbox rule that hides mail, a Defender or risk detection), and firewall detections
    that were NOT blocked. Sign-ins and web-filter hits have their own rules."""
    out = []
    for a in alerts:
        if not NEAR_MIN_LEVEL <= a.level < min_level:
            continue
        groups = a.rule_groups or []
        if a.source == "m365" and "signin" not in groups:
            out.append(a)
        elif a.source in FIREWALLS and "malicious_site" not in groups and not blocked(a):
            out.append(a)
    return out


def _web_threat(alerts: list[Alert], now: datetime) -> Iterable[Finding]:
    """An internal host and malicious web sites (FortiGate web filter), within an hour: any visit that was let through
    (high), 3 or more different blocked sites (medium, possible phish click or infection), or 20+ blocked requests to
    one site (medium, repeated beaconing). A few blocked requests stay alerts only."""
    since = now - timedelta(hours=1)
    by_host: dict[str, list[Alert]] = defaultdict(list)
    for a in alerts:
        if a.source in WEB_FILTERS and "malicious_site" in (a.rule_groups or []) and a.ts >= since and a.src_ip:
            by_host[a.src_ip].append(a)
    for host, rows in by_host.items():
        sites = Counter(str((a.raw or {}).get("hostname") or a.rule_description) for a in rows)
        allowed = [a for a in rows if "allowed" in (a.rule_groups or [])]
        beacon = [s for s, c in sites.items() if c >= 20]
        if not allowed and len(sites) < 3 and not beacon:
            continue
        label = SOURCE_LABELS.get(rows[0].source, "Firewall")
        device = rows[0].agent_name or f"the {label}"
        top = ", ".join(f"{s} ({c})" for s, c in sites.most_common(5))
        if allowed:
            title = f"{host} reached a malicious site through {device}"
            why = f"{len(allowed)} visit(s) were NOT blocked."
        elif beacon:
            title = f"{host} keeps trying to reach {beacon[0]} (blocked)"
            why = "Repeated requests to one site look like malware calling home (beaconing), even though blocked."
        else:
            title = f"{host} tried to reach {len(sites)} malicious sites (all blocked)"
            why = "Several different bad sites from one host can mean a phishing click or an infected browser."
        yield Finding(
            rule="web_threat", key=f"web_threat:{host}", severity="high" if allowed else "medium", src_ip=host,
            agent_name=host, title=title,
            summary=f"{label} web filter on {device}: {len(rows)} request(s) from {host} to {len(sites)} site(s) "
                    f"in the last hour: {top}. {why} Check this endpoint.", alerts=rows)


CORRELATION_RULES = {
    "known_bad_ip": ("Addresses on a known-bad list (abuse.ch, Spamhaus, MISP, added feeds): one incident per asset, "
                     "low when the firewall blocked them all"),
    "cloud_spray": ("Microsoft 365 failed sign-ins within 30 minutes: one address against 5+ accounts, or one account "
                    "10+ times from 3+ addresses"),
    "m365_account": ("Microsoft 365, one account within 24 hours: failures from 3+ outside addresses or 2+ "
                     "countries, a smart lockout, an Entra block of a malicious address, a flagged successful "
                     "sign-in, or any use of an emergency account"),
    "web_threat": ("An internal host and malicious web sites within an hour: any visit let through, 3+ different "
                   "blocked sites, or 20+ blocked requests to one site"),
    "lateral_movement": ("Clear NDR, one internal computer within 24 hours: remote commands to other computers "
                         "(encoded PowerShell, PsExec, service control) or program files copied to 3+ computers other "
                         "than the domain controllers"),
    "sysmon": ("Sysmon on a Windows computer (Cyber Sentinel ruleset on the Wazuh server, level 10+): an Office "
               "program starting a script or shell, encoded or downloading PowerShell, reading LSASS memory, deleting "
               "backups, switching off security tools, adding an administrator, or starting programs at sign-in. "
               "One incident per computer"),
    "password_spray": "Sign-in failures from one address on 3+ hosts within 30 minutes",
    "vpn_repeat": ("FortiGate SSL VPN: a user failing 5+ times in 24 hours from an address where that user gets in, "
                   "with no successful login since. One incident per user and address"),
    "attack_chain": "3+ different ATT&CK tactics on one host within an hour",
    "spread": "The same level 10+ rule on 3+ hosts within 30 minutes",
}


def findings(alerts: list[Alert], now: datetime, matcher=None) -> list[Finding]:
    s = get_settings()
    out = list(_known_bad_ip(alerts, matcher))  # first, so listed addresses get their own incident
    edr = [a for a in alerts if a.source == "sentinelone"]
    out += list(_sysmon(alerts, now))           # one per computer, not one per rule (EP-01)
    out += list(_high_level([a for a in alerts if a.source != "sentinelone" and not is_sysmon(a)],
                            s.incident_min_level))
    # Every SentinelOne threat or detection-rule alert is a genuine EDR detection: it opens an incident (high at least)
    out += list(_high_level(edr, EDR_MIN_LEVEL))
    if s.incident_min_level > NEAR_MIN_LEVEL:
        out += list(_high_level(_near_threshold(alerts, s.incident_min_level), NEAR_MIN_LEVEL))
    out += list(_lateral(alerts, now))           # before the attack chain, so these alerts stay together
    for rule in (_password_spray, _attack_chain, _spread, _web_threat, _cloud_spray):
        out += list(rule(alerts, now))
    return out


def _linked(db: Session, incident_id: int) -> list[Alert]:
    return list(db.execute(select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                           .where(IncidentAlert.incident_id == incident_id)).scalars())


def _refresh_bad(db: Session, inc: Incident, matcher) -> None:
    """Re-describe a known-bad-address incident from all of its alerts (addresses, counts, blocked or not)."""
    rows = _linked(db, inc.id)
    listed = sum(1 for a in rows if _bad_hit(a, matcher))
    if not listed:
        return      # every address has left the threat lists since: what was found while they were listed stays
    title, summary, severity, ip = describe_bad(rows, matcher, inc.dedup_key.split(":", 1)[1])
    if listed < len(rows) and SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(inc.severity, 0):
        # Indicators expire after a few days. An incident must not become less serious because a list forgot the
        # address: the severity and title found while it was listed are kept.
        inc.src_ip = inc.src_ip or ip
        return
    inc.title, inc.summary, inc.severity, inc.src_ip = title[:300], summary[:1000], severity, ip


def _apply(db: Session, f: Finding, now: datetime, matcher=None) -> tuple[Incident | None, bool]:
    ids = [a.id for a in f.alerts]
    held = dict(db.execute(select(IncidentAlert.alert_id, IncidentAlert.incident_id)
                           .where(IncidentAlert.alert_id.in_(ids))).all())
    linked = set(held)
    fresh = [a for a in f.alerts if a.id not in linked]
    if not fresh:
        _also_matches(db, f, set(held.values()), now)
        return None, False
    # One open incident per Microsoft 365 account while it stays open (attacks on one account go on for days)
    # and one per computer for visits to bad sites: the same browser or program goes on for days
    window = LONG_MERGE.get(f.rule, MERGE_WINDOW)
    inc = db.execute(select(Incident).where(Incident.dedup_key == f.key, Incident.status.in_(OPEN),
                                            Incident.last_seen >= now - window)
                     .order_by(Incident.id.desc()).limit(1)).scalars().first()
    created = inc is None
    if created:
        code, subject = code_subject(f)
        inc = Incident(title=f.title[:300], severity=f.severity, status="new", rule=f.rule, dedup_key=f.key[:300],
                       code=code, subject=(subject or "")[:256] or None,
                       summary=f.summary[:1000], agent_name=f.agent_name, src_ip=f.src_ip, mitre_ids=[],
                       alert_count=0, first_seen=min(a.ts for a in fresh), last_seen=max(a.ts for a in fresh),
                       created_by="system", created_at=now, updated_at=now)
        db.add(inc)
        db.flush()
    else:
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[inc.severity]:
            inc.severity = f.severity
        if f.rule in ("web_threat", "m365_account"):   # the verdict can change: keep title and summary current
            inc.title, inc.summary = f.title[:300], f.summary[:1000]
            code, subject = code_subject(f)
            inc.code, inc.subject = code, (subject or "")[:256] or None
    db.execute(insert(IncidentAlert).values([{"incident_id": inc.id, "alert_id": a.id} for a in fresh])
               .on_conflict_do_nothing())
    inc.alert_count = db.execute(select(func.count()).select_from(IncidentAlert)
                                 .where(IncidentAlert.incident_id == inc.id)).scalar_one()
    inc.first_seen = min(inc.first_seen, *(a.ts for a in fresh))
    inc.last_seen = max(inc.last_seen, *(a.ts for a in fresh))
    inc.mitre_ids = sorted(set(inc.mitre_ids or []) | {m for a in fresh for m in a.mitre_ids})[:20]
    inc.updated_at = now
    if f.rule == "known_bad_ip" and matcher:
        _refresh_bad(db, inc, matcher)
    if created:
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now,
                            text=f"Opened automatically: {f.summary}"[:4000]))
        audit.record(db, "incident.create", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"rule": f.rule, "severity": f.severity, "alerts": len(fresh)})
    return inc, created


ALSO_RULES = ("lateral_movement", "attack_chain", "spread", "password_spray", "cloud_spray", "web_threat")


def _also_matches(db: Session, f: Finding, holders: set[int], now: datetime) -> None:
    """A correlation whose alerts all belong to other incidents already (an alert belongs to one incident) opened
    nothing and was lost. It is written on the incidents that hold its alerts, once, and raises their severity."""
    if f.rule not in ALSO_RULES or not holders:
        return
    incs = list(db.execute(select(Incident).where(Incident.id.in_(sorted(holders)), Incident.status.in_(OPEN))
                           .order_by(Incident.id)).scalars())
    if not incs or any(i.rule == f.rule for i in incs):
        return                              # the correlation has its own incident
    mark = f"Also matches the correlation rule {f.rule}: "
    for inc in incs[:5]:
        if db.execute(select(IncidentNote.id).where(IncidentNote.incident_id == inc.id,
                                                    IncidentNote.text.startswith(mark)).limit(1)).first():
            continue
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[inc.severity]:
            inc.severity = f.severity
        inc.updated_at = now
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now,
                            text=(mark + f"{f.title}. {f.summary}")[:4000]))
        audit.record(db, "incident.also_matches", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"rule": f.rule, "severity": f.severity})
    db.flush()


def _touched(inc: Incident) -> bool:
    """A person has it: picked up, assigned, or moved back to Needs action by hand."""
    return inc.status != "new" or bool(inc.assignee) or bool(inc.handled_override)


def _keeper(incs: list[Incident]) -> tuple[Incident, list[Incident]]:
    """Which incident of a group survives a merge, and which are merged into it: the one a person works on, else
    the first. An incident a person has touched is never closed by a merge."""
    touched = [x for x in incs if _touched(x)]
    keep = touched[0] if touched else incs[0]
    return keep, [x for x in incs if x is not keep and not _touched(x)]


def _move_links(db: Session, src: Incident, dst: Incident) -> None:
    """Move every alert of one incident to another. An alert belongs to one incident (unique in the database), so
    the links are moved, never copied and deleted: copying conflicts on every row and the delete then loses them."""
    db.execute(update(IncidentAlert).where(IncidentAlert.incident_id == src.id).values(incident_id=dst.id))


def consolidate(db: Session, matcher, now: datetime) -> dict:
    """Clean-up of incidents opened under earlier rules, safe to run every pass (does nothing once done):

    - known-bad-address incidents opened one per address are merged into one incident per asset; the merged ones are
      closed as resolved with a note pointing at the incident that now holds their alerts;
    - untouched (status new) incidents whose every alert is now hidden by the noise policy (for example agent health
      messages) are closed as resolved.
    Every change is written to the audit log."""
    merged = closed = 0
    rows = list(db.execute(select(Incident).where(Incident.rule == "known_bad_ip", Incident.status.in_(OPEN),
                                                  Incident.created_by == "system").order_by(Incident.id)).scalars())
    groups: dict[str, list[Incident]] = defaultdict(list)
    for inc in rows:
        if inc.dedup_key.split(":", 1)[1] == (inc.agent_name or "network"):
            groups[inc.dedup_key].insert(0, inc)        # already per asset: keep it
        else:
            groups[f"known_bad_ip:{inc.agent_name or 'network'}"].append(inc)
    for key, incs in groups.items():
        if len(incs) == 1 and incs[0].dedup_key == key:
            # Re-describe now and then, so that a rule change (or a quiet asset) does not leave an old verdict
            if incs[0].updated_at < now - timedelta(minutes=10):
                _refresh_bad(db, incs[0], matcher)
                incs[0].updated_at = now
            continue
        keep, others = _keeper(incs)
        if not others and keep.dedup_key == key:        # the rest are in a person's hands: nothing to merge
            continue
        keep.dedup_key = key
        for o in others:
            _move_links(db, o, keep)
            keep.first_seen, keep.last_seen = min(keep.first_seen, o.first_seen), max(keep.last_seen, o.last_seen)
            o.status, o.closed_at, o.updated_at, o.alert_count = "resolved", now, now, 0
            o.resolution = f"Merged into #{keep.id}: known-bad addresses now make one incident per asset"
            db.add(IncidentNote(incident_id=o.id, author="system", kind="system", ts=now,
                                text=f"Closed automatically: {o.resolution}. Its alerts moved to #{keep.id}."))
        keep.alert_count = db.execute(select(func.count()).select_from(IncidentAlert)
                                      .where(IncidentAlert.incident_id == keep.id)).scalar_one()
        keep.updated_at = now
        _refresh_bad(db, keep, matcher)
        if others:
            db.add(IncidentNote(incident_id=keep.id, author="system", kind="system", ts=now,
                                text=f"Merged {len(others)} incident(s) for single addresses into this one: "
                                     + ", ".join(f"#{o.id}" for o in others[:60])))
        audit.record(db, "incident.merge", actor="system", object_type="incident", object_id=str(keep.id),
                     details={"merged": [o.id for o in others], "severity": keep.severity,
                              "reason": "known-bad addresses: one incident per asset"})
        merged += len(others)
    closed += _reclassify_m365(db, now)
    merged += _merge_m365_days(db, now)
    merged += _merge_web_repeats(db, now)
    has_visible = (select(IncidentAlert.incident_id).join(Alert, Alert.id == IncidentAlert.alert_id)
                   .where(noise.visible()))
    # Only when its alerts are still there and hidden. An incident whose alerts were deleted at the end of the
    # retention time has no visible alert either, and was closed as noise without anyone having looked at it.
    has_any = select(IncidentAlert.incident_id)
    for inc in db.execute(select(Incident).where(Incident.status == "new", Incident.created_by == "system",
                                                 Incident.alert_count > 0, Incident.id.in_(has_any),
                                                 Incident.id.not_in(has_visible))).scalars():
        inc.status, inc.closed_at, inc.updated_at = "resolved", now, now
        inc.resolution = ("Closed automatically: every alert is now classed as host or agent health or noise (see "
                          "Alert noise), not a security incident")
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now, text=inc.resolution))
        audit.record(db, "incident.auto_close", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"reason": "all alerts hidden by the noise policy", "rule": inc.rule})
        closed += 1
    return {k: v for k, v in (("merged", merged), ("closed", closed)) if v}


def _merge_web_repeats(db: Session, now: datetime) -> int:
    """Visits to bad sites opened a new incident for the same computer every day. Open ones of one computer that no
    person has touched are merged into one (the one a person works on, else the oldest), which takes the highest
    severity and the latest description. Audited; does nothing once done."""
    rows = list(db.execute(select(Incident).where(Incident.rule == "web_threat", Incident.status.in_(OPEN),
                                                  Incident.created_by == "system").order_by(Incident.id)).scalars())
    groups: dict[str, list[Incident]] = defaultdict(list)
    for inc in rows:
        groups[inc.dedup_key].append(inc)
    n = 0
    for incs in groups.values():
        touched = [x for x in incs if x.status != "new" or x.assignee or x.handled_override]
        keep = touched[0] if touched else incs[0]
        others = [x for x in incs if x is not keep and x not in touched]
        if not others:
            continue
        newest = max([keep, *others], key=lambda x: (SEVERITY_RANK[x.severity], x.last_seen))
        keep.title, keep.summary, keep.severity = newest.title, newest.summary, newest.severity
        for o in others:
            _move_links(db, o, keep)
            keep.first_seen, keep.last_seen = min(keep.first_seen, o.first_seen), max(keep.last_seen, o.last_seen)
            o.status, o.closed_at, o.updated_at, o.alert_count = "resolved", now, now, 0
            o.resolution = f"Merged into #{keep.id}: one incident per computer for visits to bad sites"
            db.add(IncidentNote(incident_id=o.id, author="system", kind="system", ts=now,
                                text=f"Closed automatically: {o.resolution}. Its alerts moved to #{keep.id}."))
        keep.alert_count = db.execute(select(func.count()).select_from(IncidentAlert)
                                      .where(IncidentAlert.incident_id == keep.id)).scalar_one()
        keep.updated_at = now
        db.add(IncidentNote(incident_id=keep.id, author="system", kind="system", ts=now,
                            text="Merged incident(s) of the same computer into this one: "
                                 + ", ".join(f"#{o.id}" for o in others[:60])))
        audit.record(db, "incident.merge", actor="system", object_type="incident", object_id=str(keep.id),
                     details={"merged": [o.id for o in others], "severity": keep.severity,
                              "reason": "visits to bad sites: one incident per computer"})
        n += len(others)
    return n


def _merge_m365_days(db: Session, now: datetime) -> int:
    """Microsoft 365 account incidents were first keyed per account AND day, so an account attacked across midnight
    (UTC) got a second incident. Open ones of the same account are merged into the oldest, keyed per account.
    Audited; does nothing once done."""
    rows = list(db.execute(select(Incident).where(Incident.rule == "m365_account", Incident.status.in_(OPEN),
                                                  Incident.created_by == "system").order_by(Incident.id)).scalars())
    groups: dict[str, list[Incident]] = defaultdict(list)
    for inc in rows:
        groups[":".join(inc.dedup_key.split(":")[:2])].append(inc)
    n = 0
    for key, incs in groups.items():
        keep, others = _keeper(incs)
        if not others and keep.dedup_key == key:
            continue
        keep.dedup_key = key
        for o in others:
            _move_links(db, o, keep)
            keep.first_seen, keep.last_seen = min(keep.first_seen, o.first_seen), max(keep.last_seen, o.last_seen)
            if SEVERITY_RANK[o.severity] > SEVERITY_RANK[keep.severity]:
                keep.severity = o.severity
            o.status, o.closed_at, o.updated_at, o.alert_count = "resolved", now, now, 0
            o.resolution = f"Merged into #{keep.id}: one incident per Microsoft 365 account"
            db.add(IncidentNote(incident_id=o.id, author="system", kind="system", ts=now,
                                text=f"Closed automatically: {o.resolution}. Its alerts moved to #{keep.id}."))
        keep.alert_count = db.execute(select(func.count()).select_from(IncidentAlert)
                                      .where(IncidentAlert.incident_id == keep.id)).scalar_one()
        keep.updated_at = now
        if others:
            db.add(IncidentNote(incident_id=keep.id, author="system", kind="system", ts=now,
                                text="Merged incident(s) of the same account into this one: "
                                     + ", ".join(f"#{o.id}" for o in others)))
            audit.record(db, "incident.merge", actor="system", object_type="incident", object_id=str(keep.id),
                         details={"merged": [o.id for o in others], "reason": "one incident per Microsoft 365 account"})
        n += len(others)
    return n


OLD_M365_SUCCESS = "m365-signin-ok"
REVIEWED_M365_SUCCESS = "m365-signin-old"


def _reclassify_m365(db: Session, now: datetime) -> int:
    """The first Microsoft 365 rule kept every successful sign-in from an address with failures (per address, not per
    account), so a shared office address made one critical alert per user. Those alerts are lowered to informational
    and the incidents made only of them are closed as false positives. Audited; does nothing once done."""
    n = db.execute(update(Alert).where(Alert.source == "m365", Alert.rule_id == OLD_M365_SUCCESS).values(
        rule_id=REVIEWED_M365_SUCCESS, level=3, severity="low",
        rule_description="Microsoft 365 sign-in succeeded (informational: kept by the earlier per-address rule, "
                         "reviewed under the per-account rule)")).rowcount
    if not n:
        return 0
    audit.record(db, "alert.reclassify", actor="system", object_type="rule", object_id=OLD_M365_SUCCESS,
                 details={"alerts": n, "new_level": 3, "reason": "successes were judged per address, not per "
                          "account: a shared organisation address made one critical alert per user"})
    other = (select(IncidentAlert.incident_id).join(Alert, Alert.id == IncidentAlert.alert_id)
             .where(Alert.rule_id != REVIEWED_M365_SUCCESS))
    closed = 0
    for inc in db.execute(select(Incident).where(Incident.status.in_(OPEN), Incident.created_by == "system",
                                                 Incident.alert_count > 0, Incident.id.not_in(other))).scalars():
        inc.status, inc.closed_at, inc.updated_at = "false_positive", now, now
        inc.resolution = ("Closed automatically: the successful sign-ins were from a shared address and were flagged "
                          "by the earlier per-address rule. Sign-ins are now judged per account; its alerts were "
                          "lowered to informational.")
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now, text=inc.resolution))
        audit.record(db, "incident.auto_close", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"reason": "rule corrected: Microsoft 365 successes judged per account", "rule": inc.rule,
                              "alerts": inc.alert_count, "status": "false_positive"})
        closed += 1
    return closed


def _split_sensor_incidents(db: Session, now: datetime) -> list[Alert]:
    """Incidents that grouped Clear NDR alerts under the sensor's own name (before per-host correlation) mixed many
    computers and the DNS servers. Close them with a note and release their alerts, so the per-host rules (lateral
    movement, attack chain) claim the real signal in this same pass."""
    released: list[Alert] = []
    rules = ("attack_chain", "spread", "high_level")
    for inc in db.execute(select(Incident).where(Incident.status.in_(OPEN), Incident.rule.in_(rules))).scalars():
        if not inc.agent_name or _is_ip(inc.agent_name):
            continue
        rows = _linked(db, inc.id)
        if not rows or {a.source for a in rows} != {"clear_ndr"}:
            continue
        db.execute(IncidentAlert.__table__.delete().where(IncidentAlert.incident_id == inc.id))
        released += rows
        inc.status, inc.closed_at, inc.updated_at, inc.alert_count = "false_positive", now, now, 0
        inc.resolution = ("Grouped under the network sensor's name; its alerts were re-assigned to per-computer "
                          "incidents (lateral movement, attack chain) and findings.")
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now, text=inc.resolution))
        audit.record(db, "incident.split", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"alerts": len(rows), "sensor": inc.agent_name})
    db.flush()
    return released


def _split_shared_incidents(db: Session, now: datetime) -> list[Finding]:
    """Incidents opened before there was one per user hold every user's alerts of one rule under the name of the
    service they share (a VPN gateway, a Microsoft 365 tenant). One login nobody can explain keeps all of them open,
    and the rules that judge a user at an address cannot settle the rest. Close such an incident with a note and
    file its alerts again, one incident per user. One a person has picked up is left as it is."""
    out: list[Finding] = []
    for inc in db.execute(select(Incident).where(Incident.status.in_(OPEN), Incident.rule == "high_level",
                                                 Incident.dedup_key.not_like("%:user:%"))).scalars():
        if _touched(inc):
            continue
        first = db.execute(select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                           .where(IncidentAlert.incident_id == inc.id).limit(1)).scalars().first()
        if first is None or not _actor(first):
            continue
        rows = _linked(db, inc.id)
        who = {_actor(a) for a in rows}
        if None in who:                     # some alerts name no user: they would have no incident to go to
            continue
        db.execute(IncidentAlert.__table__.delete().where(IncidentAlert.incident_id == inc.id))
        inc.status, inc.closed_at, inc.updated_at, inc.alert_count = "false_positive", now, now, 0
        inc.resolution = (f"Held the alerts of {len(who)} user(s) under the name of the service they share; its "
                          f"{len(rows)} alert(s) were filed again as one incident per user, each judged on its own.")
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now, text=inc.resolution))
        audit.record(db, "incident.split", actor="system", object_type="incident", object_id=str(inc.id),
                     details={"alerts": len(rows), "users": len(who)})
        out += list(_high_level(rows, 0))
    db.flush()
    return out


def _is_ip(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return False


LATE_DAYS = 30         # how far back an alert that was stored late is still evaluated
LATE_BUCKETS = 48      # hours of late alerts evaluated per pass, oldest first


def _late_findings(db: Session, now: datetime, since: datetime, matcher) -> tuple[list[Finding], int]:
    """Alerts stored in the last look-back window whose own time is older than it: an outage that was caught up, a
    backfill, a log that arrived late. The normal pass reads by event time and would never see them. Each hour of
    them is evaluated as of its own time, with the alerts around it, so the rules that count within a window work."""
    hours = max(1, get_settings().incident_lookback_hours)
    linked = select(IncidentAlert.alert_id)
    late = list(db.execute(select(Alert).where(and_(
        Alert.ingested_at >= since, Alert.ts < since, Alert.ts >= now - timedelta(days=LATE_DAYS), noise.visible(),
        Alert.id.not_in(linked))).order_by(Alert.ts).limit(20000)).scalars())
    if not late:
        return [], 0
    buckets = sorted({a.ts.replace(minute=0, second=0, microsecond=0) for a in late})[:LATE_BUCKETS]
    out: list[Finding] = []
    for start in buckets:
        asof = start + timedelta(hours=1)
        around = list(db.execute(select(Alert).where(and_(
            Alert.ts >= asof - timedelta(hours=hours), Alert.ts < asof, noise.visible())).order_by(Alert.ts))
            .scalars())
        out += findings(around, asof, matcher)
    return out, len(late)


def run(db: Session, now: datetime | None = None) -> dict:
    """Evaluate the recent alert window and open or extend incidents. Commits."""
    now = now or datetime.now(UTC)
    since = now - timedelta(hours=max(1, get_settings().incident_lookback_hours))
    alerts = list(db.execute(select(Alert).where(and_(Alert.ts >= since, noise.visible()))
                             .order_by(Alert.ts)).scalars())
    opened = extended = 0
    from .intel import Matcher
    matcher = Matcher.load(db)
    from .ndr_findings import dns_servers
    RESOLVERS.clear()
    RESOLVERS.update(dns_servers(db))
    cleaned = consolidate(db, matcher, now)
    released = _split_sensor_incidents(db, now)
    if released:
        cleaned["split_sensor_incidents"] = len(released)
        seen = {a.id for a in alerts}
        alerts += [a for a in released if a.id not in seen]
        alerts.sort(key=lambda a: a.ts)
    # Per-account Microsoft 365 first, so its alerts stay together (an alert joins one incident)
    late, n_late = _late_findings(db, now, since, matcher)
    if n_late:
        cleaned["late_alerts"] = n_late
    refiled = _split_shared_incidents(db, now)
    if refiled:
        cleaned["refiled_per_user"] = len(refiled)
    for f in [*m365_accounts(db, now), *refiled, *findings(alerts, now, matcher), *late, *_vpn_repeats(db, now)]:
        inc, created = _apply(db, f, now, matcher)
        if inc is not None:
            opened += created
            extended += not created
    db.commit()
    judged = {}
    try:
        from . import verdict
        judged = verdict.refresh(db, now, force=bool(opened or extended))
    except Exception as exc:  # noqa: BLE001 (a verdict failure must never stop incident creation)
        db.rollback()
        log.warning("verdicts failed: %s", exc)
        judged["verdict_error"] = f"verdicts: {type(exc).__name__}: {str(exc)[:200]}"   # shown on Platform health
    try:
        from . import scoring
        judged = {**judged, **scoring.refresh(db, now)}
    except Exception as exc:  # noqa: BLE001 (a scoring failure must never stop incident creation)
        db.rollback()
        log.warning("scoring failed: %s", exc)
        judged["scoring_error"] = f"scoring: {type(exc).__name__}: {str(exc)[:200]}"
    if opened or extended or cleaned:
        log.info("incidents: %d opened, %d extended %s %s", opened, extended, cleaned, judged)
    return {"opened": opened, "extended": extended, "alerts_checked": len(alerts), **cleaned, **judged}


def open_count(db: Session) -> int:
    """Open incidents that need action (not handled automatically)."""
    return db.execute(select(func.count()).select_from(Incident).where(
        Incident.status.in_(OPEN), Incident.handled_auto.is_(False))).scalar_one()
