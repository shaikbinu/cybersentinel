"""Cloud pages: the last check of each cloud account (Microsoft Azure, Oracle Cloud, Amazon Web Services, Google
Cloud): security score, recommendations, protection, alerts, exposure, changes, cost and savings. Read-only."""

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from .. import cloud
from ..db import get_db
from ..deps import Principal, require
from ..errors import Problem

router = APIRouter(prefix="/cloud", tags=["cloud"])
PAGES = {"azure": "azure", "oracle": "oci", "aws": "aws", "google": "gcp"}


@router.get("/{provider}/summary")
def summary(provider: str, p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    template = PAGES.get(provider)
    if template is None:
        raise Problem(404, "Unknown cloud")
    return cloud.summary(db, template)
