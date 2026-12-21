"""Cloud pages: the last check of the Microsoft Azure subscriptions and of the Oracle Cloud tenancy (security score,
recommendations, protection, alerts, cost and savings). Read-only."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import cloud
from ..db import get_db
from ..deps import Principal, require
from ..errors import Problem

router = APIRouter(prefix="/cloud", tags=["cloud"])
PAGES = {"azure": "azure", "oracle": "oci"}


@router.get("/{provider}/summary")
def summary(provider: str, p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    template = PAGES.get(provider)
    if template is None:
        raise Problem(404, "Unknown cloud")
    return cloud.summary(db, template)
