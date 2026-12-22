# ruff: noqa: E501  (control texts)
"""Compliance: ISO/IEC 27001:2022 Annex A controls that Cyber Sentinel can show evidence for, mapped from what it
already monitors (posture findings, log sources, threat feeds, incidents, email records, the audit log).

Read-only and indicative: it shows where the technical evidence supports a control and where it points to a gap. It is
not a certification or a full audit; most Annex A controls (policies, people, physical security) need evidence from
outside Cyber Sentinel and are not listed. Each control is one of:
  met      evidence is present and nothing open points against it,
  partial  only medium or low findings, or the evidence is incomplete,
  gap      a critical or high finding, or the evidence shows the control is not working,
  unknown  the source that would show it is not connected yet.
"""

from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import AuditLog, ConnectorStatus, Endpoint, FeedStatus, Incident

STATES = ("met", "partial", "gap", "unknown")
HIGH = {"critical", "high"}


@dataclass
class Ctx:
    db: Session
    now: datetime
    findings: list[dict]
    fresh: set[str]          # connectors that delivered data in the last day

    def matching(self, *prefixes: str) -> list[dict]:
        return [f for f in self.findings if str(f.get("code") or "").startswith(prefixes)]

    def has(self, *sources: str) -> bool:
        return any(s in self.fresh for s in sources)


def _result(state: str, evidence: str, findings: list[dict] | None = None, link: str | None = None) -> dict:
    fs = [{"code": f.get("code"), "severity": f["severity"], "title": f["title"], "link": f.get("link")}
          for f in (findings or [])]
    return {"state": state, "evidence": evidence, "findings": fs[:10], "more": max(0, len(fs) - 10), "link": link}


def _from_findings(ctx: Ctx, prefixes: tuple[str, ...], sources: tuple[str, ...], ok: str, missing: str,
                   link: str) -> dict:
    found = ctx.matching(*prefixes)
    if not found and sources and not ctx.has(*sources):
        return _result("unknown", missing, link=link)
    if any(f["severity"] in HIGH for f in found):
        return _result("gap", f"{len(found)} open finding(s), at least one high or critical.", found, link)
    if found:
        return _result("partial", f"{len(found)} open medium or low finding(s).", found, link)
    return _result("met", ok, link=link)


def threat_intel(ctx: Ctx) -> dict:
    rows = ctx.db.execute(select(FeedStatus)).scalars().all()
    if not rows:
        return _result("unknown", "No threat-intelligence feed has run yet.", link="/intel")
    recent = [r.source for r in rows if r.last_success and ctx.now - r.last_success <= timedelta(days=2)]
    if not recent:
        return _result("gap", "No threat-intelligence feed has updated in the last 2 days.", link="/intel")
    return _result("met", f"{len(recent)} feed(s) updated in the last 2 days ({', '.join(sorted(recent)[:5])}).", link="/intel")


def log_sources(ctx: Ctx) -> dict:
    rows = ctx.db.execute(select(ConnectorStatus).where(ConnectorStatus.name.in_(LOG_SOURCES))).scalars().all()
    if not rows:
        return _result("unknown", "No log source is connected yet.", link="/admin/health")
    stale = [LOG_SOURCES[r.name] for r in rows if r.name not in ctx.fresh]
    agents = ctx.matching("EP-09", "EP-10")
    if stale:
        return _result("gap", f"No data in the last day from: {', '.join(stale)}.", agents, "/admin/health")
    if agents:
        return _result("partial" if all(f["severity"] not in HIGH for f in agents) else "gap",
                       f"{len(rows)} log source(s) delivering; some agents are not reporting.", agents, "/admin/health")
    return _result("met", f"{len(rows)} log source(s) delivered data in the last day; agents reporting.", link="/admin/health")


def evidence(ctx: Ctx) -> dict:
    n = ctx.db.execute(select(func.count()).select_from(AuditLog)).scalar_one()
    return _result("met", f"Every action is kept in a hash-chained, tamper-evident audit log ({n:,} entries).",
                   link="/admin/audit")


def incident_response(ctx: Ctx) -> dict:
    from . import escalation
    pol = escalation.policy(ctx.db)
    stuck = ctx.db.execute(select(Incident).where(
        Incident.status == "new", Incident.assignee.is_(None), Incident.handled_auto.is_(False),
        Incident.severity.in_(tuple(HIGH)), Incident.created_at < ctx.now - timedelta(days=1))
        .limit(50)).scalars().all()
    found = [{"code": i.code, "severity": i.severity, "title": f"Not picked up for over a day: {i.title}",
              "link": "/incidents"} for i in stuck]
    timers = "on" if pol["enabled"] and any(pol["minutes"].values()) else "off"
    if found:
        return _result("gap", f"{len(found)} high or critical incident(s) nobody picked up for over a day; escalation timers {timers}.", found, "/incidents")
    if timers == "off":
        return _result("partial", "Escalation timers are off: an incident nobody picks up is not escalated.", link="/incidents")
    return _result("met", "Incidents are opened, tracked and escalated when nobody picks them up in time.", link="/incidents")


def email(ctx: Ctx) -> dict:
    from . import emailsec
    s = emailsec.summary(ctx.db)
    domains = [d for i in s["integrations"] for d in i["domains"]]
    if not domains:
        return _result("unknown", "Email domain security (DNS) is not set up or has not run yet.", link="/email")
    weak = [{"code": "EM", "severity": "high" if (d.get("grade") or "F") in ("D", "F") else "medium",
             "title": f"{d['domain']}: grade {d.get('grade') or 'not checked'}", "link": "/email"}
            for d in domains if (d.get("grade") or "F") not in ("A", "B")]
    if any(f["severity"] == "high" for f in weak):
        return _result("gap", "Spoofing protection (SPF, DKIM, DMARC) is weak on some domains.", weak, "/email")
    if weak:
        return _result("partial", "Spoofing protection can be improved on some domains.", weak, "/email")
    return _result("met", f"{len(domains)} mail domain(s) graded A or B for SPF, DKIM and DMARC.", link="/email")


def inventory(ctx: Ctx) -> dict:
    n = ctx.db.execute(select(func.count(func.distinct(Endpoint.name)))).scalar_one()
    if not n:
        return _result("unknown", "No endpoint inventory yet (Wazuh, SentinelOne or Active Directory).", link="/endpoints")
    found = ctx.matching("EP-11", "EP-12")
    if found:
        return _result("partial", f"{n} device(s) known; some are unmanaged or duplicated.", found, "/endpoints")
    return _result("met", f"{n} device(s) known from the connected agents and directory.", link="/endpoints")


def credentials(ctx: Ctx) -> dict:
    from . import exposure
    from . import integrations as ig
    from .models import DarkwebImport
    watched = any(r.template in (*exposure.KINDS, "hudsonrock") for r in ig.added(ctx.db)) or \
        ctx.db.execute(select(func.count()).select_from(DarkwebImport)).scalar_one() > 0
    found = ctx.matching("DW-")
    if not found and not watched:
        return _result("unknown", "Dark web and breach monitoring is not set up yet.", link="/darkweb")
    return _from_findings(ctx, ("DW-",), (), "No staff passwords found exposed in breaches or stolen by infostealers.", "", "/darkweb")


def backup(ctx: Ctx) -> dict:
    from . import backup as veeam
    if not veeam.receiving(ctx.db):
        return _result("unknown", "Backup Security (Veeam) is not connected yet.", link="/backup")
    return _from_findings(ctx, ("BK-",), (), "Backup jobs succeeded on their last run and nothing was deleted or switched off.", "", "/backup")


LOG_SOURCES = {"wazuh": "Wazuh", "fortigate": "FortiGate", "sentinelone": "SentinelOne", "clear_ndr": "Clear NDR",
               "m365": "Microsoft 365", "paloalto": "Palo Alto"}


def _f(prefixes: tuple[str, ...], sources: tuple[str, ...], ok: str, missing: str, link: str) -> Callable[[Ctx], dict]:
    return lambda ctx: _from_findings(ctx, prefixes, sources, ok, missing, link)


@dataclass(frozen=True)
class Control:
    id: str
    title: str
    theme: str
    covers: str
    check: Callable[[Ctx], dict]


ORG, TECH = "Organisational", "Technological"
M365_MISSING = "Microsoft 365 is not connected yet."
CONTROLS: tuple[Control, ...] = (
    Control("A.5.7", "Threat intelligence", ORG, "Threat feeds (CISA KEV, NVD and others) are collected and used.", threat_intel),
    Control("A.5.9", "Inventory of information and other associated assets", ORG, "Known devices from agents and the directory; unmanaged devices.", inventory),
    Control("A.5.14", "Information transfer", ORG, "Email is protected against spoofing (SPF, DKIM, DMARC).", email),
    Control("A.5.15", "Access control", ORG, "MFA and legacy sign-in rules in Microsoft 365; Active Directory access findings.",
            _f(("PS-01", "PS-02", "PS-03", "AD-"), ("m365", "active_directory"), "No open access-control findings in Microsoft 365 or Active Directory.", M365_MISSING, "/identity")),
    Control("A.5.17", "Authentication information", ORG, "Passwords exposed in breaches or stolen by infostealers.", credentials),
    Control("A.5.24", "Incident management planning and preparation", ORG, "Incidents are opened, owned and escalated in time.", incident_response),
    Control("A.5.26", "Response to information security incidents", ORG, "High and critical incidents are picked up.", incident_response),
    Control("A.5.28", "Collection of evidence", ORG, "Actions are recorded in a tamper-evident log.", evidence),
    Control("A.8.1", "User endpoint devices", TECH, "Workstations report in and run current agents.",
            _f(("EP-09", "EP-12"), ("wazuh", "sentinelone"), "Workstation agents report in and are current.", "No endpoint agents are connected yet.", "/endpoints")),
    Control("A.8.2", "Privileged access rights", TECH, "Administrators use MFA; few global administrators.",
            _f(("PS-05", "PS-07"), ("m365",), "Administrators are registered for MFA and global administrators are few.", M365_MISSING, "/identity")),
    Control("A.8.5", "Secure authentication", TECH, "MFA is enforced for users and administrators.",
            _f(("PS-01", "PS-03", "PS-04", "PS-05"), ("m365",), "MFA is enforced for users and administrators.", M365_MISSING, "/identity")),
    Control("A.8.7", "Protection against malware", TECH, "Every computer in use has EDR, with protection on.",
            _f(("EP-06", "EP-07", "EP-08"), ("sentinelone",), "Every computer in use has SentinelOne with protection on.", "SentinelOne is not connected yet.", "/endpoints")),
    Control("A.8.8", "Management of technical vulnerabilities", TECH, "Known-exploited and critical CVEs on our hosts.",
            _f(("VU-",), ("wazuh",), "No actively exploited or critical vulnerabilities found on monitored hosts.", "Wazuh is not connected yet.", "/vulnerabilities")),
    Control("A.8.9", "Configuration management", TECH, "Secure configuration of Active Directory and Microsoft 365.",
            _f(("AD-", "PS-02", "PS-06"), ("active_directory", "m365"), "No open configuration findings.", "Active Directory and Microsoft 365 are not connected yet.", "/ad")),
    Control("A.8.13", "Information backup", TECH, "Backups run, are immutable and are tested.", backup),
    Control("A.8.15", "Logging", TECH, "Security logs arrive from every source and agent.", log_sources),
    Control("A.8.16", "Monitoring activities", TECH, "Process monitoring (Sysmon) and unknown devices on the network.",
            _f(("EP-11", "EP-14"), ("wazuh",), "Monitoring covers the computers in use.", "Wazuh is not connected yet.", "/endpoints")),
    Control("A.8.20", "Networks security", TECH, "Suspicious network behaviour and exposed internet-facing names.",
            _f(("NET-", "AS-"), ("clear_ndr", "fortigate", "paloalto"), "No open network or internet-exposure findings.", "No network source (Clear NDR or FortiGate) is connected yet.", "/network")),
)


def assess(db: Session, now: datetime | None = None, findings: list[dict] | None = None) -> dict:
    from .routers.alerts import _findings
    now = now or datetime.now(UTC)
    fresh = {r.name for r in db.execute(select(ConnectorStatus)).scalars()
             if r.last_success and now - r.last_success <= timedelta(days=1)}
    ctx = Ctx(db, now, _findings(db) if findings is None else findings, fresh)
    rows = [{"id": c.id, "title": c.title, "theme": c.theme, "covers": c.covers, **c.check(ctx)} for c in CONTROLS]
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in STATES}
    assessed = counts["met"] + counts["partial"] + counts["gap"]
    score = round(100 * (counts["met"] + 0.5 * counts["partial"]) / assessed) if assessed else None
    return {"standard": "ISO/IEC 27001:2022", "annex_a_total": 93, "controls": rows, "counts": counts,
            "score": score, "checked_at": now}
