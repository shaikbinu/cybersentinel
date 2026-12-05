"""Alert noise control: what is noisiest, what is suppressed, and the suppression list (audited)."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from .. import audit, noise
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Alert, AlertSuppression
from ..schemas import SuppressionIn, SuppressionOut

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _matched(db: Session, s: AlertSuppression, since: datetime) -> int:
    cond = [Alert.source == s.source, Alert.ts >= since]
    if s.rule_id:
        cond.append(Alert.rule_id == s.rule_id)
    if s.agent_name:
        cond.append(Alert.agent_name == s.agent_name)
    if s.rule_group:
        cond.append(Alert.rule_groups.any(s.rule_group))
    return db.execute(select(func.count()).select_from(Alert).where(and_(*cond), ~noise.protected())).scalar_one()


def _out(db: Session, s: AlertSuppression, since: datetime) -> SuppressionOut:
    return SuppressionOut(id=s.id, source=s.source, rule_id=s.rule_id, agent_name=s.agent_name,
                          rule_group=s.rule_group, reason=s.reason, category=s.category, created_by=s.created_by,
                          created_at=s.created_at, matched_24h=_matched(db, s, since))


@router.get("/noise")
def alert_noise(hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("incidents.read")),
                db: Session = Depends(get_db)):
    """Top rules and agents by alert count (suppressed ones marked), and agent health issues."""
    since = datetime.now(UTC) - timedelta(hours=hours)
    total = db.execute(select(func.count()).select_from(Alert).where(Alert.ts >= since)).scalar_one()
    return {"hours": hours, "total": total, "suppressed": noise.suppressed_count(db, since),
            "top_rules": noise.top_rules(db, since), "top_agents": noise.top_agents(db, since),
            "agent_health": noise.agent_health_issues(db, since),
            "operational": noise.category_issues(db, since, "operational"),
            "protected_groups": noise.protected_groups()}


@router.get("/suppressions", response_model=list[SuppressionOut])
def list_suppressions(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(hours=24)
    rows = db.execute(select(AlertSuppression).order_by(AlertSuppression.id)).scalars().all()
    return [_out(db, s, since) for s in rows]


@router.post("/suppressions", response_model=SuppressionOut, status_code=201)
def add_suppression(body: SuppressionIn, request: Request, p: Principal = Depends(require("detections.manage")),
                    db: Session = Depends(get_db)):
    fields = {k: (v.strip() if isinstance(v, str) else v) or None
              for k, v in body.model_dump(include={"rule_id", "agent_name", "rule_group"}).items()}
    if not any(fields.values()):
        raise Problem(400, "Give a rule id, an agent name or a rule group")
    dup = db.execute(select(AlertSuppression.id).where(AlertSuppression.source == body.source, *[
        (getattr(AlertSuppression, k) == v) if v else getattr(AlertSuppression, k).is_(None)
        for k, v in fields.items()])).first()
    if dup:
        raise Problem(409, "An identical suppression already exists")
    s = AlertSuppression(source=body.source, reason=body.reason.strip(), category=body.category,
                         created_by=p.user.username, **fields)
    db.add(s)
    db.flush()
    audit.record(db, "alerts.suppression.add", actor_id=p.user.id, actor=p.user.username,
                 object_type="alert_suppression", object_id=str(s.id), ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None),
                 details={**fields, "source": s.source, "reason": s.reason, "category": s.category})
    db.commit()
    db.refresh(s)
    return _out(db, s, datetime.now(UTC) - timedelta(hours=24))


@router.delete("/suppressions/{sid}", status_code=204)
def remove_suppression(sid: int, request: Request, p: Principal = Depends(require("detections.manage")),
                       db: Session = Depends(get_db)):
    s = db.get(AlertSuppression, sid)
    if s is None:
        raise Problem(404, "Suppression not found")
    details = {"rule_id": s.rule_id, "agent_name": s.agent_name, "rule_group": s.rule_group, "reason": s.reason}
    db.delete(s)
    audit.record(db, "alerts.suppression.remove", actor_id=p.user.id, actor=p.user.username,
                 object_type="alert_suppression", object_id=str(sid), ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None), details=details)
    db.commit()



