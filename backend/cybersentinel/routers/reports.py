"""Reports: the full security posture report (every area the console monitors, a rating, impact and remediation).
Opening it is audited because it lists accounts and hosts."""

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from .. import audit, posture
from ..db import get_db
from ..deps import Principal, client_ip, require

router = APIRouter(prefix="/reports", tags=["reports"])


@router.get("/posture")
def posture_report(request: Request, p: Principal = Depends(require("incidents.read")),
                   db: Session = Depends(get_db)):
    from .darkweb import own_domains
    out = posture.build(db)
    out["organisation"] = sorted(own_domains(db))
    audit.record(db, "report.posture", actor_id=p.user.id, actor=p.user.username, object_type="report",
                 object_id="posture", ip=client_ip(request), details={"score": out["overall"]["score"]})
    db.commit()
    return out
