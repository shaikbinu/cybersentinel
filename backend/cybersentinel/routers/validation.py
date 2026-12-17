"""Security Validation page: read-only MITRE ATT&CK coverage map from the sources and alerts already here."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import coverage
from ..db import get_db
from ..deps import Principal, require

router = APIRouter(prefix="/validation", tags=["validation"])


@router.get("/coverage")
def attack_coverage(p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    return coverage.assess(db)
