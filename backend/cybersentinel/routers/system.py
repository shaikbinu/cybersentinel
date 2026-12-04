"""Health endpoints. /api/v1/health is public liveness; /dashboard/health is the signed-in view."""

from fastapi import APIRouter, Depends
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from .. import __version__
from ..db import get_db
from ..deps import Principal, require
from ..schemas import ComponentHealth, HealthOut

router = APIRouter(tags=["system"])

# Modules that are planned but not deployed yet are reported as such, so the dashboard is honest.
_LATER = [
    ("Wazuh connector", "module 2"),
    ("Event pipeline and detection", "module 3"),
    ("Threat intelligence", "module 4"),
    ("AI Gateway", "module 5"),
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
    comps += [ComponentHealth(name=n, status="not_installed", detail=f"Arrives with {m}") for n, m in _LATER]
    return HealthOut(status="ok" if ok else "degraded", version=__version__, components=comps)
