"""Email Security page: the last DNS check of our own mail domains (SPF, DKIM, DMARC, MX, MTA-STS). Read-only."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import emailsec
from ..db import get_db
from ..deps import Principal, require

router = APIRouter(prefix="/email", tags=["email"])


@router.get("/summary")
def summary(p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    return emailsec.summary(db)
