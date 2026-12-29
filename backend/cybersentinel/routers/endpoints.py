"""Endpoint Security page: Wazuh and SentinelOne agents (health, versions, coverage), coverage against Active
Directory, and SentinelOne threats and detection-rule (STAR) alerts.

Shows activity even when there are no threats: each connector's last pass and what the SentinelOne console itself
reports (every status), so "connected but quiet" is visible as such.
"""

import csv
import io
import re
from collections import Counter
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..models import AdAssessment, AdComputer, Alert, ConnectorStatus, Endpoint, Integration
from .identity import _cell
from .system import connector_state

router = APIRouter(prefix="/endpoints", tags=["endpoints"])
SOURCES = {"wazuh": "Wazuh", "sentinelone": "SentinelOne"}
STALE = timedelta(days=7)
AD_ACTIVE = timedelta(days=30)      # an AD computer counts as in use when it logged on in the last 30 days
_TRAIL = re.compile(r"(\s+[\d.]+)+$")


def short(name: str | None) -> str:
    return (name or "").split(".")[0].strip().lower()


def os_family(os: str | None) -> str:
    """'Microsoft Windows Server 2019 Standard 10.0.17763.9487' and 'Windows Server 2019 Standard 17763' -> the same
    'Windows Server 2019 Standard' (build numbers dropped)."""
    o = re.sub(r"^Microsoft\s+", "", (os or "").strip())
    return _TRAIL.sub("", o) or "unknown"


def version_key(v: str | None) -> tuple[int, ...]:
    return tuple(int(x) for x in re.findall(r"\d+", v or ""))


def _top(values, n: int = 12) -> list[dict]:
    c = Counter(values)
    rows = [{"value": v, "count": k} for v, k in c.most_common(n)]
    rest = sum(c.values()) - sum(r["count"] for r in rows)
    return rows + ([{"value": "other", "count": rest}] if rest else [])


def _ad(db: Session, agents: list[Endpoint], now: datetime) -> dict | None:
    comps = db.execute(select(AdComputer)).scalars().all()
    if not comps:
        return None
    last = db.execute(select(AdAssessment.finished_at).where(AdAssessment.status == "done")
                      .order_by(AdAssessment.id.desc()).limit(1)).scalar()
    active = [c for c in comps if c.enabled and c.last_logon and now - c.last_logon <= AD_ACTIVE]
    have = {s: {short(a.name) for a in agents if a.source == s} for s in SOURCES}
    ad_names = {c.name for c in active}

    def gaps(src: str) -> list[dict]:
        return [{"name": c.name, "dns": c.dns, "os": c.os, "last_logon": c.last_logon}
                for c in sorted(active, key=lambda c: c.name) if c.name not in have[src]]
    return {"assessed_at": last, "computers": len(comps), "active": len(active), "active_days": AD_ACTIVE.days,
            "with_sentinelone": len(ad_names & have["sentinelone"]), "with_wazuh": len(ad_names & have["wazuh"]),
            "missing_sentinelone": gaps("sentinelone"), "missing_wazuh": gaps("wazuh"),
            "sentinelone_not_in_ad": len(have["sentinelone"] - {c.name for c in comps})}


def missing_edr(db: Session, now: datetime | None = None) -> list[dict]:
    """Computers in use without a SentinelOne agent: AD computers that logged on in the last 30 days and hosts whose
    Wazuh agent was seen in that time. Empty while SentinelOne has no agents (not set up)."""
    now = now or datetime.now(UTC)
    agents = db.execute(select(Endpoint)).scalars().all()
    s1 = {short(a.name) for a in agents if a.source == "sentinelone"}
    if not s1:
        return []
    out: dict[str, dict] = {}
    for c in db.execute(select(AdComputer).where(AdComputer.enabled.is_(True),
                                                 AdComputer.last_logon >= now - AD_ACTIVE)).scalars():
        if c.name and c.name not in s1:
            out[c.name] = {"name": c.name, "os": c.os, "seen": c.last_logon, "why": "Active Directory logon"}
    for a in agents:
        h = short(a.name)
        if a.source == "wazuh" and h and h not in s1 and a.last_seen and now - a.last_seen <= AD_ACTIVE:
            prev = out.get(h)
            out[h] = {"name": h, "os": a.os, "seen": max(filter(None, (a.last_seen, prev and prev["seen"]))),
                      "why": "Active Directory logon and Wazuh agent" if prev else "Wazuh agent"}
    return sorted(out.values(), key=lambda x: x["name"])


def _attention(agents: list[Endpoint], now: datetime) -> list[dict]:
    out = []
    names = Counter((a.source, short(a.name)) for a in agents)
    for a in agents:
        base = {"source": a.source, "name": a.name, "ip": a.ip, "last_seen": a.last_seen}
        if names[(a.source, short(a.name))] > 1:
            out.append({**base, "kind": "duplicate", "detail": f"{names[(a.source, short(a.name))]} agents share this "
                        "host name: an old or reinstalled agent to remove from the console"})
        if a.last_seen and now - a.last_seen > STALE:
            out.append({**base, "kind": "offline", "detail": f"not seen for {(now - a.last_seen).days} days"})
        elif a.source == "wazuh" and a.status not in ("active",):
            out.append({**base, "kind": "offline", "detail": f"Wazuh status {a.status}"})
        if (a.ip or "").startswith("169.254."):
            out.append({**base, "kind": "no_address", "detail": "self-assigned 169.254 address: no DHCP or network"})
    order = {"offline": 0, "duplicate": 1, "no_address": 2}
    return sorted(out, key=lambda x: (order[x["kind"]], x["name"].lower()))


@router.get("/summary")
def summary(days: int = Query(30, ge=1, le=90), p: Principal = Depends(require("incidents.read")),
            db: Session = Depends(get_db)):
    now = datetime.now(UTC)
    since = now - timedelta(days=days)
    agents = db.execute(select(Endpoint).order_by(Endpoint.name)).scalars().all()
    connectors, breakdown, latest = [], {}, {}
    outdated = 0
    for name, label in SOURCES.items():
        row = Integration.find(db, name)
        st = ConnectorStatus.find(db, name)
        d = (st.detail or {}) if st else {}
        state, why = connector_state(db, name, now)
        mine = [a for a in agents if a.source == name]
        newest = max((a.version for a in mine if a.version), key=version_key, default=None)
        old = sum(1 for a in mine if a.version and newest and version_key(a.version) < version_key(newest))
        outdated += old
        latest[name] = newest
        if mine:
            breakdown[name] = {"os": _top(os_family(a.os) for a in mine),
                               "groups": _top(" / ".join(a.groups) or "none" for a in mine),
                               "versions": sorted(_top((a.version or "unknown" for a in mine), 20),
                                                  key=lambda r: version_key(r["value"]), reverse=True)}
        threats = db.execute(select(func.count()).select_from(Alert).where(
            Alert.source == name, Alert.ts >= since)).scalar_one() if name == "sentinelone" else None
        connectors.append({
            "source": name, "label": label, "state": state, "problem": why,
            "configured": bool(row and row.secret_fields) or st is not None,
            "enabled": bool(row is None or row.enabled),
            "last_success": st.last_success if st else None, "last_attempt": st.last_attempt if st else None,
            "agents": len(mine), "active": sum(1 for a in mine if a.status == "active"),
            "stale": sum(1 for a in mine if a.last_seen and now - a.last_seen > STALE),
            "outdated": old, "latest_version": newest,
            "agents_updated": max((a.updated_at for a in mine), default=None),
            "threats": threats, "threats_last_pass": d.get("threats_read"), "new_last_pass": d.get("new_alerts"),
            "star_error": d.get("star_error"), "reported": d.get("reported"), "console": d.get("console")})
    by_host: dict[str, set[str]] = {}
    for a in agents:
        by_host.setdefault(short(a.name), set()).add(a.source)
    coverage = None
    if {"wazuh", "sentinelone"} <= {a.source for a in agents}:
        coverage = {"both": sum(1 for s in by_host.values() if len(s) == 2),
                    "wazuh_only": sorted(h for h, s in by_host.items() if s == {"wazuh"})[:500],
                    "sentinelone_only": sorted(h for h, s in by_host.items() if s == {"sentinelone"})[:500]}
    ad = _ad(db, agents, now)
    s1_hosts = {short(a.name) for a in agents if a.source == "sentinelone"}
    tiles = {"hosts": len(by_host), "agents": len(agents),
             "active": sum(1 for a in agents if a.status == "active"),
             "offline": sum(1 for a in agents if a.last_seen and now - a.last_seen > STALE), "outdated": outdated,
             "edr_coverage": round(100 * ad["with_sentinelone"] / ad["active"]) if ad and ad["active"]
             else round(100 * len(s1_hosts) / len(by_host)) if by_host else None,
             "edr_coverage_basis": "ad" if ad and ad["active"] else "agents"}
    threats = [{"id": a.id, "ts": a.ts, "severity": a.severity, "rule": a.rule_description, "host": a.agent_name,
                "ip": a.agent_ip, "kind": "detection rule" if "star" in (a.rule_groups or []) else "threat",
                "status": ((a.raw or {}).get("threatInfo") or {}).get("mitigationStatus")
                or ((a.raw or {}).get("alertInfo") or {}).get("incidentStatus"), "file": a.location}
               for a in db.execute(select(Alert).where(Alert.source == "sentinelone", Alert.ts >= since)
                                   .order_by(Alert.ts.desc()).limit(200)).scalars()]
    from .. import incidents, noise, sysmon
    from ..models import Incident
    open_inc = [{"id": i.id, "code": i.code, "severity": i.severity, "title": i.title, "status": i.status,
                 "subject": i.subject or i.agent_name, "last_seen": i.last_seen, "alerts": i.alert_count}
                for i in db.execute(select(Incident).where(Incident.status.in_(incidents.OPEN),
                                                           Incident.code.like("EP-%"))
                                    .order_by(Incident.last_seen.desc()).limit(50)).scalars()]
    day = now - timedelta(hours=24)
    top = [{"source": r[0], "rule_id": r[1], "rule": r[2], "host": r[3], "level": r[4], "count": r[5], "last": r[6]}
           for r in db.execute(select(Alert.source, Alert.rule_id, func.max(Alert.rule_description), Alert.agent_name,
                                      func.max(Alert.level), func.count(), func.max(Alert.ts))
                               .where(Alert.source.in_(tuple(SOURCES)), Alert.ts >= day, Alert.level >= 7,
                                      noise.visible())
                               .group_by(Alert.source, Alert.rule_id, Alert.agent_name)
                               .order_by(func.max(Alert.level).desc(), func.count().desc()).limit(15)).all()]
    return {
        "days": days, "tiles": tiles, "open_incidents": open_inc, "top_alerts": top,
        "missing_edr": missing_edr(db, now), "connectors": connectors, "breakdown": breakdown, "coverage": coverage,
        "ad": ad, "attention": _attention(agents, now)[:1000], "threats": threats, "sysmon": sysmon.coverage(db, now),
        "agents": [{"source": a.source, "name": a.name, "ip": a.ip, "os": a.os, "status": a.status,
                    "version": a.version, "groups": a.groups or [], "last_seen": a.last_seen,
                    "stale": bool(a.last_seen and now - a.last_seen > STALE),
                    "outdated": bool(a.version and latest.get(a.source)
                                     and version_key(a.version) < version_key(latest[a.source]))}
                   for a in agents[:5000]],
    }


@router.get("/ad-gaps.csv")
def ad_gaps_csv(request: Request, agent: str = Query("sentinelone", pattern="^(sentinelone|wazuh)$"),
                p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """Computers in use in Active Directory (enabled, logged on in the last 30 days) without the given agent.
    Audited (it lists host names)."""
    now = datetime.now(UTC)
    ad = _ad(db, db.execute(select(Endpoint)).scalars().all(), now) or {}
    rows = ad.get(f"missing_{agent}") or []
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Computer", "DNS name", "Operating system", "Last logon (UTC)", f"Missing agent: {SOURCES[agent]}"])
    for r in rows:
        w.writerow([_cell(r["name"]), _cell(r["dns"]), _cell(r["os"]), _cell(r["last_logon"]), "yes"])
    audit.record(db, "endpoints.export", actor_id=p.user.id, actor=p.user.username, object_type="endpoints",
                 object_id=f"ad-gaps-{agent}", ip=client_ip(request), details={"rows": len(rows)})
    db.commit()
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="ad-without-{agent}-{now:%Y%m%d}.csv"'})


def _is_server(a: Endpoint) -> bool:
    return (a.details or {}).get("machine_type") == "server" or "server" in (a.os or "").lower()


def _private(ip: str | None) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return False
    return a.is_private and not a.is_loopback and not a.is_link_local


def endpoint_findings(db: Session, now: datetime | None = None) -> list[dict]:
    """Endpoint posture findings for the Alerts page (codes EP-07 to EP-12, and EP-14 for Sysmon). Advice only;
    nothing is changed."""
    from ..connectors import ad
    now = now or datetime.now(UTC)
    agents = db.execute(select(Endpoint)).scalars().all()
    dc_names = set(db.execute(select(AdComputer.name).where(AdComputer.is_dc.is_(True))).scalars())
    dc_ips = set(ad.wanted_dcs(db))
    out: list[dict] = []

    def add(code, sev, subject, title, steps, seen=None):
        out.append({"code": code, "severity": sev, "category": "Endpoint", "source": "Endpoint monitoring",
                    "subject": subject, "title": title, "steps": steps, "seen": seen, "link": "/endpoints"})

    for a in agents:
        d = a.details or {}
        if a.source != "sentinelone" or d.get("decommissioned") or d.get("uninstalled"):
            continue
        why = []
        if d.get("infected"):
            why.append("marked infected (an active threat is not resolved)")
        if d.get("mitigation_mode") == "detect":
            why.append("policy in Detect only mode (threats are reported, not stopped)")
        if d.get("operational_state") and d["operational_state"] not in ("na", "enabled", "none"):
            why.append(f"protection {d['operational_state'].replace('_', ' ')}")
        if d.get("pending_uninstall"):
            why.append("uninstall pending")
        if why:
            add("EP-07", "high", a.name, f"SentinelOne protection weakened on {a.name}: " + "; ".join(why),
                "Open the agent in the SentinelOne console: set the policy to Protect, re-enable the agent, cancel "
                "an uninstall nobody requested, and resolve open threats. Find out who changed it.", a.last_seen)
    for a in agents:
        if not (a.last_seen and now - a.last_seen > STALE):
            continue
        is_dc = short(a.name) in dc_names or (a.ip or "") in dc_ips
        if is_dc or _is_server(a):
            add("EP-08", "high", a.name, f"{'Domain controller' if is_dc else 'Server'} {a.name}: "
                f"{SOURCES[a.source]} agent offline for {(now - a.last_seen).days} days",
                f"Check that the {SOURCES[a.source]} agent service runs on {a.name} and can reach its manager; "
                "if the server was retired, remove the agent from the console.", a.last_seen)
    ws = [a for a in agents if a.last_seen and now - a.last_seen > STALE and not _is_server(a)
          and short(a.name) not in dc_names]
    if ws:
        add("EP-09", "medium", f"{len(ws)} workstation(s)", f"{len(ws)} workstation agent(s) offline for 7+ days: "
            + ", ".join(sorted({a.name for a in ws})[:15]) + (" …" if len(ws) > 15 else ""),
            "Laptops away from the office reconnect on their own. Remove agents of retired machines from the "
            "console; check the agent on machines that are still in use.")
    for a in agents:
        if a.source == "wazuh" and a.status != "active" and (short(a.name) in dc_names or (a.ip or "") in dc_ips):
            add("EP-10", "high", a.name, f"Wazuh agent on domain controller {a.name} is {a.status}"
                + (f" (last seen {(now - a.last_seen).days} days ago)" if a.last_seen else ""),
                "Restart the Wazuh agent on the domain controller and check it reaches the Wazuh manager: without it "
                "no AD security events (logons, group changes, DCSync) are collected from this DC.", a.last_seen)
    known = {(a.ip or "").strip() for a in agents} | dc_ips
    week = now - timedelta(days=7)
    seen = db.execute(select(Alert.src_ip, func.max(Alert.ts)).where(
        Alert.source.in_(("fortigate", "clear_ndr")), Alert.ts >= week, Alert.src_ip.is_not(None))
        .group_by(Alert.src_ip)).all()
    unmanaged = sorted(ip for ip, _ in seen if _private(ip) and ip not in known)
    if unmanaged:
        add("EP-11", "medium", f"{len(unmanaged)} address(es)", f"{len(unmanaged)} internal device(s) in firewall or "
            "network detections this week with no Wazuh or SentinelOne agent: " + ", ".join(unmanaged[:15])
            + (" …" if len(unmanaged) > 15 else ""),
            "Identify each device (DHCP lease, switch port). Install an agent if it is a computer; if it is a "
            "printer, phone or appliance, put it on its own network segment.")
    for src in SOURCES:
        mine = [a for a in agents if a.source == src and a.version]
        newest = max((a.version for a in mine), key=version_key, default=None)
        if not newest:
            continue
        nk = version_key(newest)
        behind = [a for a in mine if version_key(a.version)[:2] < nk[:2]]
        if behind:
            add("EP-12", "low", f"{len(behind)} agent(s)", f"{len(behind)} {SOURCES[src]} agent(s) a release or more "
                f"behind {newest}", f"Update the {SOURCES[src]} agents (upgrade policy in the console).")
        names = Counter(short(a.name) for a in agents if a.source == src)
        dups = sorted(n for n, k in names.items() if k > 1 and n)
        if dups:
            add("EP-12", "low", f"{len(dups)} host name(s)", f"{SOURCES[src]}: duplicate agents for "
                + ", ".join(dups[:15]) + (" …" if len(dups) > 15 else ""),
                "Remove the older, offline agent of each host from the console (reinstalled or renamed machines).")
    from .. import sysmon
    return out + sysmon.findings(db, now)

@router.get("/assets")
def asset_register(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """One record per computer, merged from the agents, Active Directory and what the network saw."""
    from .. import assets
    return assets.register(db)


@router.get("/assets/{name}")
def asset_detail(name: str, p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """Everything known about one computer: protection, incidents, alerts, vulnerabilities, backup."""
    from fastapi import HTTPException

    from .. import assets
    d = assets.detail(db, name[:128])
    if d is None:
        raise HTTPException(status_code=404, detail="No such asset")
    return d
