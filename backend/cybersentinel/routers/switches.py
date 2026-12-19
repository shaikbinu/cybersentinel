"""Switches page: events from Huawei and HP switches, received as syslog by Wazuh (switches.py)."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from .. import switches
from ..db import get_db
from ..deps import Principal, require

router = APIRouter(prefix="/switches", tags=["switches"])


@router.get("/summary")
def summary(hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("incidents.read")),
            db: Session = Depends(get_db)):
    return switches.summary(db, datetime.now(UTC), hours)
