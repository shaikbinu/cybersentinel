"""Asset register and asset page: one record per computer, merged from what the console already holds.

Nothing new is collected and nothing is stored: each read merges the SentinelOne and Wazuh agents, the Active
Directory computers of the latest assessment, and the internal addresses that only the firewall or the network
sensor saw. Each asset carries its open incidents, vulnerabilities, recent alerts and its coverage gaps (no EDR
agent, not in Active Directory, agent silent). Owner and criticality are not recorded yet.

Two rules keep the register quiet. A missing Wazuh agent is a gap on servers and domain controllers only, because
workstations are covered by the EDR agent and Wazuh is not rolled out to them. An address no agent reports is listed
as an unknown device only when it has an open incident or at least MIN_UNKNOWN_ALERTS detections in the week, and
being unknown is its kind, not a coverage gap.
"""

from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from . import noise
from .models import AdComputer, Alert, Endpoint, Incident, Kev, Vulnerability
from .routers.endpoints import AD_ACTIVE, SOURCES, STALE, _is_server, _private, short

WEEK = timedelta(days=7)
MAX_UNKNOWN = 500
MIN_UNKNOWN_ALERTS = 10          # below this, and with no open incident, an unknown address is not listed
WAZUH_KINDS = ("server", "domain controller")
_HOST = func.lower(func.split_part(Alert.agent_name, ".", 1))


def _blank(name: str) -> dict:
    return {"name": name, "kind": "workstation", "os": None, "ips": set(), "last_user": None, "agents": {},
            "ad": None, "last_seen": None, "open_incidents": 0, "alerts_7d": 0,
            "vulns": {"critical": 0, "high": 0, "exploited": 0, "total": 0}, "gaps": []}


def _later(a: datetime | None, b: datetime | None) -> datetime | None:
    return max(filter(None, (a, b)), default=None)


def register(db: Session, now: datetime | None = None, every_unknown: bool = False) -> dict:
    now = now or datetime.now(UTC)
    agents = db.execute(select(Endpoint)).scalars().all()
    comps = db.execute(select(AdComputer)).scalars().all()
    have = {s: any(a.source == s for a in agents) for s in SOURCES}
    assets: dict[str, dict] = {}
    for e in agents:
        d = e.details or {}
        if not short(e.name) or d.get("decommissioned") or d.get("uninstalled"):
            continue
        a = assets.setdefault(short(e.name), _blank(short(e.name)))
        a["os"] = a["os"] or e.os
        a["ips"] |= {ip for ip in (e.ip, *(d.get("ips") or [])) if ip and _private(ip)}
        a["last_user"] = a["last_user"] or d.get("last_user")
        a["last_seen"] = _later(a["last_seen"], e.last_seen)
        prev = a["agents"].get(e.source)
        if prev is None or (e.last_seen and (prev["last_seen"] is None or e.last_seen > prev["last_seen"])):
            a["agents"][e.source] = {"status": e.status, "version": e.version, "last_seen": e.last_seen,
                                     "stale": bool(e.last_seen and now - e.last_seen > STALE),
                                     "mode": d.get("mitigation_mode"), "state": d.get("operational_state"),
                                     "infected": bool(d.get("infected")), "groups": e.groups or []}
        if _is_server(e):
            a["kind"] = "server"
    for c in comps:
        in_use = bool(c.enabled and c.last_logon and now - c.last_logon <= AD_ACTIVE)
        if not c.name or (c.name not in assets and not in_use and not c.is_dc):
            continue                # a stale or disabled directory object with no agent is not a computer in use
        a = assets.setdefault(c.name, _blank(c.name))
        a["ad"] = {"enabled": c.enabled, "last_logon": c.last_logon, "is_dc": c.is_dc, "dns": c.dns}
        a["os"] = a["os"] or c.os
        a["last_seen"] = _later(a["last_seen"], c.last_logon)
        if c.is_dc:
            a["kind"] = "domain controller"
        elif "server" in (c.os or "").lower():
            a["kind"] = "server"
    by_ip = {ip: a for a in assets.values() for ip in a["ips"]}

    # Internal addresses in firewall or network detections this week that no agent reports: devices nobody identified
    seen = db.execute(select(Alert.src_ip, func.count(), func.max(Alert.ts)).where(
        Alert.source.in_(("fortigate", "clear_ndr")), Alert.ts >= now - WEEK, Alert.src_ip.is_not(None),
        noise.visible()).group_by(Alert.src_ip)).all()
    unknown = 0
    for ip, n, last in sorted(seen, key=lambda r: -r[1]):
        a = by_ip.get(ip)
        if a is None and _private(ip) and unknown < MAX_UNKNOWN:
            unknown += 1
            a = assets[ip] = by_ip[ip] = _blank(ip)
            a.update(kind="unknown device", ips={ip}, last_seen=last)
        if a is not None:
            a["alerts_7d"] += n
    for host, n in db.execute(select(_HOST, func.count()).where(
            Alert.source.in_(tuple(SOURCES)), Alert.ts >= now - WEEK, Alert.level >= 7, noise.visible())
            .group_by(_HOST)).all():
        if host in assets:
            assets[host]["alerts_7d"] += n

    vhost = func.lower(func.split_part(Vulnerability.host, ".", 1))
    for host, sev, n, kev in db.execute(select(vhost, Vulnerability.severity, func.count(), func.count(Kev.cve))
                                        .outerjoin(Kev, Kev.cve == Vulnerability.cve)
                                        .group_by(vhost, Vulnerability.severity)).all():
        if host in assets:
            v = assets[host]["vulns"]
            v["total"] += n
            v["exploited"] += kev
            if sev in ("critical", "high"):
                v[sev] += n

    from .incidents import OPEN
    for name, ip, subject in db.execute(select(Incident.agent_name, Incident.src_ip, Incident.subject)
                                        .where(Incident.status.in_(OPEN)).limit(2000)).all():
        hit = {id(a): a for a in (assets.get(short(name)), by_ip.get(ip or ""), assets.get(short(subject)),
                                  by_ip.get(subject or "")) if a is not None}
        for a in hit.values():
            a["open_incidents"] += 1

    quiet = [k for k, a in assets.items() if a["kind"] == "unknown device" and not a["open_incidents"]
             and a["alerts_7d"] < MIN_UNKNOWN_ALERTS]
    if not every_unknown:
        for k in quiet:
            del assets[k]
    for a in assets.values():
        a["gaps"] = _gaps(a, have, bool(comps), now)
        a["ips"] = sorted(a["ips"])
    rows = sorted(assets.values(), key=lambda a: (-a["open_incidents"], -len(a["gaps"]), -a["vulns"]["exploited"],
                                                   -a["alerts_7d"], a["name"]))
    kinds = Counter(a["kind"] for a in rows)
    return {"generated_at": now, "sources": {**have, "ad": bool(comps)},
            "tiles": {"assets": len(rows), "servers": kinds["server"], "domain_controllers": kinds["domain controller"],
                      "workstations": kinds["workstation"], "unknown": kinds["unknown device"],
                      "unknown_quiet": len(quiet), "unknown_min_alerts": MIN_UNKNOWN_ALERTS,
                      "with_gaps": sum(1 for a in rows if a["gaps"]),
                      "with_open_incidents": sum(1 for a in rows if a["open_incidents"])},
            "assets": rows[:5000]}


def _gaps(a: dict, have: dict, ad_read: bool, now: datetime) -> list[str]:
    if a["kind"] == "unknown device":
        return []                   # nothing is known about it: that is its kind, shown in its own tab, not a gap
    out = []
    for src, label in SOURCES.items():
        ag = a["agents"].get(src)
        if ag is None and have[src] and (src != "wazuh" or a["kind"] in WAZUH_KINDS):
            out.append(f"No {label} agent")
        elif ag and ag["stale"]:
            out.append(f"{label} agent silent for {(now - ag['last_seen']).days} days")
    s1 = a["agents"].get("sentinelone")
    if s1 and s1["mode"] == "detect":
        out.append("SentinelOne in Detect only mode (threats are reported, not stopped)")
    if s1 and s1["infected"]:
        out.append("SentinelOne marks it infected (an open threat)")
    if ad_read and a["ad"] is None:
        out.append("Not in Active Directory (not joined, or the object was removed)")
    return out


def detail(db: Session, name: str, now: datetime | None = None) -> dict | None:
    """Everything known about one computer. `name` is a host name, or an address for a device no agent reports."""
    now = now or datetime.now(UTC)
    reg = register(db, now, every_unknown=True)
    key = short(name)
    a = next((x for x in reg["assets"] if x["name"] == key or name in x["ips"]), None)
    if a is None:
        return None
    ips, host = list(a["ips"]), a["name"]
    conds = [func.lower(func.split_part(Incident.agent_name, ".", 1)) == host, func.lower(Incident.subject) == host]
    if ips:
        conds += [Incident.src_ip.in_(ips), Incident.subject.in_(ips), Incident.agent_name.in_(ips)]
    incs = db.execute(select(Incident).where(or_(*conds), Incident.last_seen >= now - timedelta(days=30))
                      .order_by(Incident.last_seen.desc()).limit(50)).scalars().all()
    incidents = [{"id": i.id, "code": i.code, "severity": i.severity, "title": i.title, "status": i.status,
                  "verdict": i.verdict, "lane": i.lane, "handled_auto": i.handled_auto, "last_seen": i.last_seen,
                  "alerts": i.alert_count} for i in incs]

    groups: dict[tuple, dict] = {}

    def collect(where) -> None:
        for src, rid, desc, lvl, n, last in db.execute(
                select(Alert.source, Alert.rule_id, func.max(Alert.rule_description), func.max(Alert.level),
                       func.count(), func.max(Alert.ts)).where(Alert.ts >= now - WEEK, noise.visible(), where)
                .group_by(Alert.source, Alert.rule_id).order_by(func.count().desc()).limit(40)).all():
            g = groups.setdefault((src, rid), {"source": src, "rule_id": rid, "rule": desc, "level": lvl, "count": 0,
                                               "last": last})
            g["count"] += n
            g["last"] = _later(g["last"], last)
    if a["kind"] != "unknown device":
        collect(_HOST == host)
    if ips:
        collect(Alert.src_ip.in_(ips) & Alert.source.in_(("fortigate", "clear_ndr", "paloalto")))
    alerts = sorted(groups.values(), key=lambda g: (-g["level"], -g["count"]))[:40]

    vrows = db.execute(select(Vulnerability, Kev.cve, Kev.ransomware, Kev.due_date)
                       .outerjoin(Kev, Kev.cve == Vulnerability.cve)
                       .where(func.lower(func.split_part(Vulnerability.host, ".", 1)) == host)
                       .order_by(Kev.cve.is_(None), Vulnerability.score.desc().nulls_last()).limit(100)).all()
    vulns = [{"cve": v.cve, "severity": v.severity, "score": v.score, "package": v.package, "version": v.version,
              "exploited": k is not None, "ransomware": bool(r), "fix_by": due} for v, k, r, due in vrows]

    backups = None
    from . import backup
    if a["kind"] != "unknown device" and backup.receiving(db):
        mine = [m for m in backup.summary(db, now, days=7)["machines"] if short(m["name"]) == host]
        # Veeam reports virtual machines by their VM name, which often differs from the host name, so an empty
        # match is shown on the page as "none under this name" and is not counted as a coverage gap.
        backups = {"machines": mine, "protected": bool(mine)}

    return {"asset": a, "incidents": incidents, "alerts": alerts, "vulnerabilities": vulns, "backup": backups,
            "generated_at": now}
