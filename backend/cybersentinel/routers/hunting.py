"""Threat Hunting page: the hunt library and read-only searches over stored alerts. Needs hunts.run; every run is
audited with the hunt or the filters used."""

import re

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from .. import audit, hunting
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem

router = APIRouter(prefix="/hunting", tags=["hunting"])
RUN = "hunts.run"
MITRE_RE = re.compile(r"^T\d{4}(\.\d{3})?$", re.I)


def _record(db: Session, p: Principal, request: Request, what: str, details: dict, rows: int) -> None:
    audit.record(db, "hunt.run", actor_id=p.user.id, actor=p.user.username, object_type="hunt", object_id=what,
                 ip=client_ip(request), details={**details, "rows": rows})
    db.commit()


@router.get("/hunts")
def hunts(p: Principal = Depends(require(RUN))):
    return {"hunts": [{"key": h.key, "title": h.title, "hypothesis": h.hypothesis, "mitre": list(h.mitre),
                       "next_steps": h.next_steps} for h in hunting.HUNTS],
            "max_days": hunting.MAX_DAYS, "max_rows": hunting.MAX_ROWS}


@router.post("/hunts/{key}/run")
def run_hunt(key: str, request: Request, days: int = Query(7, ge=1, le=hunting.MAX_DAYS),
             p: Principal = Depends(require(RUN)), db: Session = Depends(get_db)):
    h = hunting.BY_KEY.get(key)
    if h is None:
        raise Problem(404, "No such hunt")
    rows = h.run(db, hunting.since(days))
    _record(db, p, request, key, {"days": days}, len(rows))
    return {"key": key, "days": days, "rows": rows, "capped": len(rows) >= hunting.MAX_ROWS}


@router.post("/search")
def search(request: Request, days: int = Query(7, ge=1, le=hunting.MAX_DAYS),
           text: str = Query("", max_length=100), agent: str = Query("", max_length=128),
           src_ip: str = Query("", max_length=64, pattern=r"^[0-9a-fA-F.:]*$"),
           rule_id: str = Query("", max_length=32, pattern=r"^[A-Za-z0-9_.-]*$"),
           mitre: str = Query("", max_length=12), min_level: int = Query(0, ge=0, le=15),
           source: str = Query("", max_length=32, pattern=r"^[a-z0-9_]*$"),
           p: Principal = Depends(require(RUN)), db: Session = Depends(get_db)):
    if mitre and not MITRE_RE.match(mitre):
        raise Problem(422, "MITRE technique looks like T1059 or T1059.001")
    filters = {k: v for k, v in {"text": text.strip(), "agent": agent.strip(), "src_ip": src_ip, "rule_id": rule_id,
                                 "mitre": mitre, "min_level": min_level, "source": source}.items() if v}
    rows = hunting.search(db, hunting.since(days), **filters)
    _record(db, p, request, "search", {"days": days, **filters}, len(rows))
    return {"days": days, "rows": rows, "capped": len(rows) >= hunting.MAX_ROWS}
