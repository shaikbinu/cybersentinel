"""Attack Surface page: internet-facing names found passively (certificate-transparency logs and public DNS)."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import attacksurface
from ..db import get_db
from ..deps import Principal, require

router = APIRouter(prefix="/attack-surface", tags=["attack-surface"])


@router.get("/summary")
def summary(p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    return attacksurface.summary(db)
