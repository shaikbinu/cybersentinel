"""Settings page: organisation settings (editable, audited) and the server-side platform settings (read-only)."""

from fastapi import APIRouter, Depends, Request
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.orm import Session

from .. import audit, orgsettings
from ..db import get_db
from ..deps import Principal, client_ip, require

router = APIRouter(prefix="/settings", tags=["settings"])
MANAGE = "settings.manage"


class OrganisationIn(BaseModel):
    name: str = Field("", max_length=100)
    work_start: int = Field(ge=0, le=23)
    work_end: int = Field(ge=1, le=24)
    work_days: list[int] = Field(min_length=1, max_length=7)

    @model_validator(mode="after")
    def _check(self):
        if self.work_end <= self.work_start:
            raise ValueError("Working hours must end after they start")
        if any(d not in orgsettings.DAYS for d in self.work_days):
            raise ValueError("Working days are 1 (Monday) to 7 (Sunday)")
        return self


def _out(db: Session) -> dict:
    return {"organisation": orgsettings.get(db), "platform": orgsettings.platform(),
            "site_env": "/etc/cybersentinel/site.env"}


@router.get("")
def get_settings_page(p: Principal = Depends(require(MANAGE)), db: Session = Depends(get_db)):
    return _out(db)


@router.put("/organisation")
def set_organisation(body: OrganisationIn, request: Request, p: Principal = Depends(require(MANAGE)),
                     db: Session = Depends(get_db)):
    old, new = orgsettings.save(db, body.model_dump(), p.user.id)
    if old != new:
        audit.record(db, "settings.organisation", actor_id=p.user.id, actor=p.user.username, object_type="setting",
                     object_id=orgsettings.KEY, ip=client_ip(request),
                     trace_id=getattr(request.state, "trace_id", None), details={"from": old, "to": new})
    db.commit()
    return _out(db)
