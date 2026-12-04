"""Health endpoints. /api/v1/health is public liveness; /dashboard/health is the signed-in view."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .. import __version__
from ..config import get_settings
from ..db import get_db
from ..deps import Principal, require
from ..models import AuditLog, FeedItem, FeedStatus, SessionRow
from ..schemas import ComponentHealth, DataSource, HealthOut, Kpi, OverviewOut, Series, TrendPoint

router = APIRouter(tags=["system"])

# Components that are planned but not deployed yet are reported as such, so the dashboard is honest.
_LATER = ["Wazuh connector", "Event pipeline", "Threat intelligence", "AI Gateway"]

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


def _feed_state(db: Session, now: datetime) -> tuple[str, str | None]:
    rows = db.execute(select(FeedStatus)).scalars().all()
    if not rows:
        return "not_connected", None
    fresh = [r for r in rows if r.last_success and now - r.last_success < _FEED_FRESH]
    if len(fresh) == len(rows):
        last = max(r.last_success for r in fresh)
        return "connected", f"Updated {last.isoformat()}"
    errors = "; ".join(f"{r.source}: {r.last_error}" for r in rows if r.last_error)
    return ("degraded" if fresh or any(r.last_success for r in rows) else "not_connected"), (errors or "Stale")[:300]


_SOURCES = [
    ("wazuh", "Wazuh", "Endpoint and log events"),
    ("fortigate", "FortiGate", "Firewall"),
    ("sentinelone", "SentinelOne", "EDR"),
    ("clear_ndr", "Clear NDR", "Network detection"),
    ("public_feeds", "CISA KEV and NVD", "Public vulnerability feeds"),
    ("misp", "MISP", "Threat intelligence platform"),
    ("m365", "Microsoft 365 / Entra", "Identity and email"),
]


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
    comps += [ComponentHealth(name=n, status="not_installed") for n in _LATER]
    return HealthOut(status="ok" if ok else "degraded", version=__version__, components=comps)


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
    by_hour = {r[0].astimezone(UTC).replace(minute=0, second=0, microsecond=0): r[1] for r in rows}
    start = now.replace(minute=0, second=0, microsecond=0) - timedelta(hours=23)
    points = [TrendPoint(ts=start + timedelta(hours=i), value=by_hour.get(start + timedelta(hours=i), 0))
              for i in range(24)]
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

    kpis = [
        Kpi(key="open_incidents", label="Open incidents", value=None),
        Kpi(key="alerts_24h", label="Alerts (24 h)", value=None),
        Kpi(key="critical", label="Critical findings", value=None),
        Kpi(key="endpoints", label="Monitored endpoints", value=None),
        Kpi(key="kev_30d", label="Newly exploited CVEs (30 d)", value=kev_30,
            hint="Added to the CISA Known Exploited Vulnerabilities catalogue"),
        Kpi(key="console_failures", label="Failed console sign-ins (24 h)", value=failed,
            hint="Wrong passwords, codes and denied actions on this console"),
        Kpi(key="sessions", label="Active analyst sessions", value=sessions),
    ]
    ok = _db_ok(db)
    health = [ComponentHealth(name="API", status="ok"), ComponentHealth(name="Database", status="ok" if ok else "down")]
    health += [ComponentHealth(name=n, status="not_installed") for n in _LATER]
    return OverviewOut(
        generated_at=now,
        kpis=kpis,
        sources=[DataSource(key=k, name=n, kind=kind, status=feed_status if k == "public_feeds" else "not_connected",
                            detail=feed_detail if k == "public_feeds" else None) for k, n, kind in _SOURCES],
        incidents_visible="incidents.read" in p.permissions,
        incidents=[], severity=None, alert_trend=None, top_assets=[], threat_origins=[], sites=site_marker(),
        threat_feed=[{"title": f.title, "source": "CISA KEV" if f.source == "cisa_kev" else "NVD",
                      "severity": f.severity, "exploited": f.exploited, "published_at": f.published_at,
                      "url": f.url, "id": f.external_id} for f in feed_rows],
        console_activity=Series(key="console_signins", label="Console sign-ins", points=points),
        health=health,
    )
