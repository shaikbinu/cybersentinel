"""Health endpoints. /api/v1/health is public liveness; /dashboard/health is the signed-in view."""

import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request
from sqlalchemy import and_, case, func, literal, select, text
from sqlalchemy.dialects.postgresql import ARRAY, aggregate_order_by
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session
from sqlalchemy.types import Text

from .. import __version__, ai, attack_map, audit, incidents, noise, platform_health, vault
from ..config import get_settings
from ..connectors.wazuh import severity_for
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Alert, AuditLog, ConnectorStatus, Endpoint, FeedItem, FeedStatus, Incident, SessionRow
from ..schemas import ComponentHealth, DataSource, HealthOut, Kpi, OverviewOut, Series, TrendPoint, UnsealIn

log = logging.getLogger("cybersentinel.system")
router = APIRouter(tags=["system"])

# Components that are planned but not deployed yet are reported as such, so the dashboard is honest.
_CONNECTOR_FRESH = timedelta(minutes=15)

# Data sources in onboarding order. Connectors (module 2 onwards) replace these static rows with live status.
# Approximate city locations for common deployment time zones, used for the "monitored site" marker when
# CS_SITE_LAT / CS_SITE_LON are not set.
_TZ_SITES = {
    "Asia/Dubai": ("Dubai", 25.20, 55.27),
    "Asia/Riyadh": ("Riyadh", 24.71, 46.68),
    "Asia/Qatar": ("Doha", 25.29, 51.53),
    "Asia/Bahrain": ("Manama", 26.23, 50.59),
    "Asia/Kuwait": ("Kuwait City", 29.38, 47.99),
    "Asia/Muscat": ("Muscat", 23.59, 58.41),
    "Europe/London": ("London", 51.51, -0.13),
    "Asia/Kolkata": ("Mumbai", 19.08, 72.88),
    "Asia/Singapore": ("Singapore", 1.35, 103.82),
}

_FEED_FRESH = timedelta(hours=6)


def site_marker() -> list[dict]:
    s = get_settings()
    if s.site_lat is not None and s.site_lon is not None:
        return [{"lat": s.site_lat, "lon": s.site_lon, "label": s.site_label or "Monitored site"}]
    known = _TZ_SITES.get(s.display_timezone)
    if known:
        return [{"lat": known[1], "lon": known[2], "label": s.site_label or f"{known[0]} (deployment)"}]
    return []


def _feed_state(db: Session, now: datetime, sources: tuple[str, ...] = ("cisa_kev", "nvd")) -> tuple[str, str | None]:
    rows = db.execute(select(FeedStatus).where(FeedStatus.source.in_(sources))).scalars().all()
    if not rows:
        return "not_connected", None
    fresh = [r for r in rows if r.last_success and now - r.last_success < _FEED_FRESH]
    if len(fresh) == len(rows):
        last = max(r.last_success for r in fresh)
        return "connected", f"Updated {last.isoformat()}"
    errors = "; ".join(f"{r.source}: {r.last_error}" for r in rows if r.last_error)
    return ("degraded" if fresh or any(r.last_success for r in rows) else "not_connected"), (errors or "Stale")[:300]


def connector_state(db: Session, name: str, now: datetime) -> tuple[str, str | None]:
    row = ConnectorStatus.find(db, name)
    if row is None:
        return "not_connected", None
    if row.last_success and now - row.last_success < _CONNECTOR_FRESH and not (
            row.last_error and row.last_attempt and row.last_attempt > row.last_success):
        return "connected", None
    return ("degraded" if row.last_success else "not_connected"), (row.last_error or "No recent data")[:300]


def _health_status(state: str) -> str:
    return {"connected": "ok", "degraded": "degraded"}.get(state, "not_installed")


def _hourly(rows: list, now: datetime) -> list[TrendPoint]:
    by_hour = {r[0].astimezone(UTC).replace(minute=0, second=0, microsecond=0): r[1] for r in rows}
    start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    return [TrendPoint(ts=start + timedelta(hours=i), value=by_hour.get(start + timedelta(hours=i), 0))
            for i in range(24)]


def _grouped_alerts(db: Session, since: datetime, limit: int = 10) -> list[dict]:
    """Current findings: alerts of the last 24 h grouped by rule and endpoint, so one rule repeating on one host
    is a single row with a count. Ordered by highest level, then most recent. FortiGate web filter alerts are grouped
    by the internal host that made the request (not by the firewall that logged it): "host X tried to reach N
    malicious sites", because that endpoint is the one to look at."""
    web = and_(Alert.source == "fortigate", Alert.rule_groups.overlap(literal(["web"], ARRAY(Text))))
    host = case((web, func.coalesce(Alert.src_ip, Alert.agent_name)), else_=Alert.agent_name)
    latest = func.array_agg(aggregate_order_by(Alert.id, Alert.ts.desc()))[1]
    rows = db.execute(
        select(Alert.rule_id, host, func.max(Alert.level), func.count(), func.min(Alert.ts),
               func.max(Alert.ts), latest, func.bool_or(web),
               func.count(func.distinct(Alert.raw["hostname"].astext)),
               func.count().filter(incidents.blocked_sql()))
        .where(Alert.ts >= since, Alert.severity != "low", noise.visible())
        .group_by(Alert.rule_id, host)
        .order_by(func.max(Alert.level).desc(), func.max(Alert.ts).desc()).limit(limit)).all()
    by_id = {a.id: a for a in db.execute(select(Alert).where(Alert.id.in_([r[6] for r in rows]))).scalars()}
    out = []
    for rule_id, agent, level, count, first, last, aid, is_web, sites, blocked in rows:
        a = by_id[aid]
        rule = a.rule_description
        if is_web:
            cat = str((a.raw or {}).get("catdesc") or "malicious")
            rule = (f"{agent} tried to reach {sites or 1} site(s) rated {cat}"
                    + (f", all blocked by {a.agent_name}" if blocked == count else f", {count - blocked} NOT blocked"))
        out.append({"id": aid, "ts": last, "first_ts": first, "count": count, "severity": severity_for(level),
                    "level": level, "rule": rule, "rule_id": rule_id, "agent": agent,
                    "mitre": a.mitre_ids[:3]})
    return out


_SOURCES = [
    ("wazuh", "Wazuh", "Endpoint and log events"),
    ("fortigate", "FortiGate", "Firewall"),
    ("paloalto", "Palo Alto", "Firewall"),
    ("sentinelone", "SentinelOne", "EDR"),
    ("clear_ndr", "Clear NDR", "Network detection"),
    ("public_feeds", "CISA KEV and NVD", "Public vulnerability feeds"),
    ("indicator_feeds", "abuse.ch and Spamhaus", "Known-bad IP addresses"),
    ("misp", "MISP", "Threat intelligence platform"),
    ("m365", "Microsoft 365 / Entra", "Identity and email"),
]


def _ai_health() -> ComponentHealth:
    st = ai.status()
    if not st["enabled"]:
        return ComponentHealth(name="AI Gateway", status="not_installed", detail="AI switched off")
    if st["available"]:
        return ComponentHealth(name="AI Gateway", status="ok", detail="Local model: " + ", ".join(st["models"]))
    return ComponentHealth(name="AI Gateway", status="degraded", detail=st["detail"])


def _db_ok(db: Session) -> bool:
    try:
        db.execute(text("SELECT 1"))
        return True
    except SQLAlchemyError:
        return False


@router.get("/health", response_model=HealthOut)
def health(db: Session = Depends(get_db)):
    ok = _db_ok(db)
    return HealthOut(status="ok" if ok else "down", version=__version__,
                     components=[ComponentHealth(name="database", status="ok" if ok else "down")])


@router.get("/dashboard/health", response_model=HealthOut)
def dashboard_health(p: Principal = Depends(require("dashboard.read")), db: Session = Depends(get_db)):
    ok = _db_ok(db)
    comps = [ComponentHealth(name="API", status="ok"),
             ComponentHealth(name="Database", status="ok" if ok else "down")]
    w_state, w_detail = connector_state(db, "wazuh", datetime.now(UTC))
    comps.append(ComponentHealth(name="Wazuh connector", status=_health_status(w_state), detail=w_detail))
    f_state, f_detail = _feed_state(db, datetime.now(UTC))
    comps.append(ComponentHealth(name="Threat intelligence", status=_health_status(f_state), detail=f_detail))
    comps.append(_ai_health())
    v = platform_health.vault_state()
    comps.append(ComponentHealth(
        name="OpenBao (secrets)", status="ok" if v["reachable"] and not v["sealed"] else "down",
        detail=None if v["reachable"] and not v["sealed"] else
        (f"Sealed: unseal progress {v['progress']} of {v['threshold']}" if v["reachable"] else v["detail"])))
    return HealthOut(status="ok" if ok else "degraded", version=__version__, components=comps)


UNSEAL_PERMS = ("settings.manage", "connectors.manage")


@router.get("/dashboard/platform")
def platform_problems(p: Principal = Depends(require("dashboard.read")), db: Session = Depends(get_db)):
    """Is the platform itself able to see? OpenBao seal state and current problems, computed live."""
    v = platform_health.vault_state()
    return {"vault": v, "problems": platform_health.problems(db, vault_now=v),
            "can_unseal": bool(p.permissions.intersection(UNSEAL_PERMS)), "checked_at": datetime.now(UTC)}


@router.post("/dashboard/platform/unseal")
def unseal(body: UnsealIn, request: Request, p: Principal = Depends(require(*UNSEAL_PERMS)),
           db: Session = Depends(get_db)):
    """One custodian's unseal key share, passed straight to OpenBao (sys/unseal), or a reset of the progress.

    The share is never stored, logged or audited; only who submitted one and the progress are recorded. OpenBao
    itself decides: three valid shares out of five unseal it."""
    before = platform_health.vault_state()
    if not before["reachable"]:
        raise Problem(503, f"OpenBao is not reachable: {before['detail']}")
    if not before["sealed"] and not body.reset:
        return {"vault": before}
    try:
        vault._call("POST", "sys/unseal", body={"reset": True} if body.reset else {"key": (body.key or "").strip()})
        result = "reset" if body.reset else "accepted"
    except vault.VaultError:
        result = "rejected"
    after = platform_health.vault_state()
    audit.record(db, "vault.unseal", outcome="success" if result != "rejected" else "failure",
                 actor_id=p.user.id, actor=p.user.username, object_type="vault", object_id="openbao",
                 ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details={"result": result, "progress": after["progress"], "threshold": after["threshold"],
                          "sealed": after["sealed"]})
    db.commit()
    if result == "rejected":
        raise Problem(400, "OpenBao did not accept that key share; check it and try again")
    return {"vault": after}


@router.get("/dashboard/overview", response_model=OverviewOut)
def dashboard_overview(p: Principal = Depends(require("dashboard.read")), db: Session = Depends(get_db)):
    """SOC overview. Sections without a data source return null or empty lists; the console shows an empty
    state for them. Nothing here is sample data."""
    now = datetime.now(UTC)
    since = now - timedelta(hours=24)
    hour = func.date_trunc("hour", AuditLog.ts)
    rows = db.execute(
        select(hour, func.count()).where(AuditLog.ts >= since, AuditLog.action.in_(["auth.login", "auth.mfa_enrolled"]),
                                         AuditLog.outcome == "success").group_by(hour)
    ).all()
    points = _hourly(rows, now)
    failed = db.execute(select(func.count()).select_from(AuditLog).where(
        AuditLog.ts >= since, AuditLog.outcome.in_(["failure", "denied"]),
        AuditLog.action.in_(["auth.login", "auth.mfa", "authz.denied"]))).scalar_one()
    sessions = db.execute(select(func.count()).select_from(SessionRow).where(
        SessionRow.revoked_at.is_(None), SessionRow.mfa_ok.is_(True), SessionRow.expires_at > now)).scalar_one()

    feed_status, feed_detail = _feed_state(db, now)
    feed_rows = db.execute(select(FeedItem).order_by(FeedItem.published_at.desc(), FeedItem.id.desc()).limit(40)
                           ).scalars().all() if feed_status != "not_connected" else []
    kev_30 = db.execute(select(func.count()).select_from(FeedItem).where(
        FeedItem.source == "cisa_kev", FeedItem.published_at >= now - timedelta(days=30))).scalar_one() \
        if feed_status != "not_connected" else None

    # Wazuh (module 2). Alert data is shown only to roles that may read incident data.
    w_state, w_detail = connector_state(db, "wazuh", now)
    soc = w_state != "not_connected" and "incidents.read" in p.permissions
    alerts_24h = critical_24h = endpoints = suppressed_24h = None
    total_ep = 0
    severity, trend, top_assets, recent = None, None, [], []
    if soc:
        recent_q = and_(Alert.ts >= since, noise.visible())
        suppressed_24h = noise.suppressed_count(db, since)
        by_sev = dict(db.execute(select(Alert.severity, func.count()).where(recent_q).group_by(Alert.severity)).all())
        severity = {k: int(by_sev.get(k, 0)) for k in ("critical", "high", "medium", "low")}
        alerts_24h = sum(severity.values())
        critical_24h = severity["critical"]
        ahour = func.date_trunc("hour", Alert.ts)
        trend = [Series(key="wazuh_alerts", label="Wazuh alerts",
                        points=_hourly(db.execute(select(ahour, func.count()).where(recent_q).group_by(ahour)).all(),
                                       now))]
        top_assets = [{"name": n, "count": c} for n, c in db.execute(
            select(Alert.agent_name, func.count().label("n")).where(recent_q, Alert.agent_name.is_not(None))
            .group_by(Alert.agent_name).order_by(func.count().desc()).limit(6)).all()]
        recent = _grouped_alerts(db, since)
    if w_state != "not_connected":
        endpoints = db.execute(select(func.count()).select_from(Endpoint).where(Endpoint.status == "active")
                               ).scalar_one()
        total_ep = db.execute(select(func.count()).select_from(Endpoint)).scalar_one()

    open_incidents, incident_rows = None, []
    if "incidents.read" in p.permissions:
        open_incidents = incidents.open_count(db)
        incident_rows = [{"id": str(i.id), "title": i.title, "severity": i.severity, "status": i.status,
                          "created_at": i.created_at, "last_seen": i.last_seen, "asset": i.agent_name or i.src_ip,
                          "alert_count": i.alert_count}
                         for i in db.execute(select(Incident).where(Incident.status.in_(incidents.OPEN),
                                                                    Incident.handled_auto.is_(False))
                                             .order_by(case(incidents.SEVERITY_RANK, value=Incident.severity,
                                                            else_=0).desc(), Incident.last_seen.desc())
                                             .limit(8)).scalars()]

    kpis = [
        Kpi(key="open_incidents", label="Incidents needing action", value=open_incidents,
            hint="Open, not handled automatically" if open_incidents is not None else None),
        Kpi(key="alerts_24h", label="Alerts (24 h)", value=alerts_24h,
            hint="Wazuh alerts at or above the configured rule level" if alerts_24h is not None else None),
        Kpi(key="critical", label="Critical alerts (24 h)", value=critical_24h,
            hint="Wazuh rule level 12 and above" if critical_24h is not None else None),
        Kpi(key="endpoints", label="Monitored endpoints", value=endpoints,
            hint=f"Active Wazuh agents of {total_ep} enrolled" if endpoints is not None else None),
        Kpi(key="kev_30d", label="Newly exploited CVEs (30 d)", value=kev_30,
            hint="Added to the CISA Known Exploited Vulnerabilities catalogue"),
        Kpi(key="console_failures", label="Failed console sign-ins (24 h)", value=failed,
            hint="Wrong passwords, codes and denied actions on this console"),
        Kpi(key="sessions", label="Active analyst sessions", value=sessions),
    ]
    origins, map_meta = [], None
    if "incidents.read" in p.permissions:
        try:
            with db.begin_nested():
                m = attack_map.build(db, now)
            origins, map_meta = m.pop("countries"), m
        except SQLAlchemyError:
            log.exception("attack map not built")
    ok = _db_ok(db)
    health = [ComponentHealth(name="API", status="ok"), ComponentHealth(name="Database", status="ok" if ok else "down")]
    health.append(ComponentHealth(name="Wazuh connector", status=_health_status(w_state), detail=w_detail))
    health.append(ComponentHealth(name="Threat intelligence", status=_health_status(feed_status), detail=feed_detail))
    for key, label in (("fortigate", "FortiGate connector"), ("clear_ndr", "Clear NDR connector"),
                       ("sentinelone", "SentinelOne connector"), ("m365", "Microsoft 365 connector"),
                       ("paloalto", "Palo Alto connector")):
        st, detail = connector_state(db, key, now)
        if st != "not_connected" or detail:
            health.append(ComponentHealth(name=label, status=_health_status(st), detail=detail))
    health.append(_ai_health())
    state = {"public_feeds": (feed_status, feed_detail), "wazuh": (w_state, w_detail),
             "indicator_feeds": _feed_state(db, now, ("feodo", "spamhaus_drop")),
             "misp": _feed_state(db, now, ("misp",)),
             "fortigate": connector_state(db, "fortigate", now), "clear_ndr": connector_state(db, "clear_ndr", now),
             "sentinelone": connector_state(db, "sentinelone", now), "m365": connector_state(db, "m365", now),
             "paloalto": connector_state(db, "paloalto", now)}
    return OverviewOut(
        generated_at=now,
        kpis=kpis,
        sources=[DataSource(key=k, name=n, kind=kind, status=state.get(k, ("not_connected", None))[0],
                            detail=state.get(k, ("not_connected", None))[1]) for k, n, kind in _SOURCES],
        incidents_visible="incidents.read" in p.permissions,
        incidents=incident_rows, severity=severity, alert_trend=trend, top_assets=top_assets, recent_alerts=recent,
        suppressed_24h=suppressed_24h,
        threat_origins=origins, attack_map=map_meta, sites=site_marker(),
        threat_feed=[{"title": f.title, "source": "CISA KEV" if f.source == "cisa_kev" else "NVD",
                      "severity": f.severity, "exploited": f.exploited, "published_at": f.published_at,
                      "url": f.url, "id": f.external_id} for f in feed_rows],
        console_activity=Series(key="console_signins", label="Console sign-ins", points=points),
        health=health,
    )
