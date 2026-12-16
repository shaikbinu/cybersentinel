"""Compliance page: ISO/IEC 27001:2022 Annex A controls with the evidence Cyber Sentinel holds. Read-only."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import compliance
from ..db import get_db
from ..deps import Principal, require

router = APIRouter(prefix="/compliance", tags=["compliance"])


@router.get("/iso27001")
def iso27001(p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    return compliance.assess(db)
