"""Backup Security page: Veeam Backup & Replication events, received through the Wazuh agent on the backup server
(backup.py). Read-only."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from .. import backup
from ..db import get_db
from ..deps import Principal, require

router = APIRouter(prefix="/backup", tags=["backup"])


@router.get("/summary")
def summary(days: int = Query(7, ge=1, le=30), p: Principal = Depends(require("assessments.read")),
            db: Session = Depends(get_db)):
    return backup.summary(db, datetime.now(UTC), days)
