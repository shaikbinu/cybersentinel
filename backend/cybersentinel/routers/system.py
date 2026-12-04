"""Health endpoints. /api/v1/health is public liveness; /dashboard/health is the signed-in view."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends
from sqlalchemy import func, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .. import __version__
from ..db import get_db
from ..deps import Principal, require
from ..models import AuditLog, SessionRow
from ..schemas import ComponentHealth, DataSource, HealthOut, Kpi, OverviewOut, Series, TrendPoint

router = APIRouter(tags=["system"])

# Components that are planned but not deployed yet are reported as such, so the dashboard is honest.
_LATER = ["Wazuh connector", "Event pipeline", "Threat intelligence", "AI Gateway"]

# Data sources in onboarding order. Connectors (module 2 onwards) replace these static rows with live status.
_SOURCES = [
    ("wazuh", "Wazuh", "Endpoint and log events"),
    ("fortigate", "FortiGate", "Firewall"),
    ("sentinelone", "SentinelOne", "EDR"),
    ("clear_ndr", "Clear NDR", "Network detection"),
    ("misp", "MISP and feeds", "Threat intelligence"),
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

    kpis = [
        Kpi(key="open_incidents", label="Open incidents", value=None),
        Kpi(key="alerts_24h", label="Alerts (24 h)", value=None),
        Kpi(key="critical", label="Critical findings", value=None),
        Kpi(key="endpoints", label="Monitored endpoints", value=None),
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
        sources=[DataSource(key=k, name=n, kind=kind, status="not_connected") for k, n, kind in _SOURCES],
        incidents_visible="incidents.read" in p.permissions,
        incidents=[], severity=None, alert_trend=None, top_assets=[], threat_origins=[], sites=[], threat_feed=[],
        console_activity=Series(key="console_signins", label="Console sign-ins", points=points),
        health=health,
    )
