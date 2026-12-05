"""Network Security page: FortiGate and Clear NDR activity from the network connectors (module 8)."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import ColumnElement, func, literal, or_, select
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Session
from sqlalchemy.types import Text

from .. import intel, noise
from ..db import get_db
from ..deps import Principal, require
from ..incidents import BLOCKED_ACTIONS
from ..models import Alert, ConnectorStatus, Integration

router = APIRouter(prefix="/network", tags=["network"])
SOURCES = {"fortigate": "FortiGate", "clear_ndr": "Clear NDR"}


def _blocked() -> ColumnElement[bool]:
    action = func.lower(func.coalesce(Alert.raw["action"].astext, Alert.raw["alert"]["action"].astext, ""))
    return or_(Alert.rule_groups.overlap(literal(["blocked"], ARRAY(Text))),
               action.in_(sorted(BLOCKED_ACTIONS)))


@router.get("/summary")
def summary(hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("incidents.read")),
            db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(hours=hours)
    base = (Alert.source.in_(tuple(SOURCES)), Alert.ts >= since, noise.visible())
    blocked = _blocked()

    devices = []
    for name, label in SOURCES.items():
        row = db.get(Integration, name)
        st = db.get(ConnectorStatus, name)
        d = (st.detail or {}) if st else {}
        devices.append({
            "source": name, "label": label, "configured": bool(row and row.secret_fields),
            "enabled": bool(row and row.enabled), "last_success": st.last_success if st else None,
            "last_error": st.last_error if st else None, "device": d.get("device"),
            "address": d.get("address"), "unavailable": d.get("unavailable") or []})

    totals = {r[0]: {"alerts": r[1], "blocked": r[2], "critical": r[3], "high": r[4]} for r in db.execute(
        select(Alert.source, func.count(), func.count().filter(blocked),
               func.count().filter(Alert.severity == "critical"), func.count().filter(Alert.severity == "high"))
        .where(*base).group_by(Alert.source)).all()}

    rules = [{"source": r[0], "rule_id": r[1], "description": r[2], "level": r[3], "count": r[4], "blocked": r[5]}
             for r in db.execute(
                 select(Alert.source, Alert.rule_id, func.max(Alert.rule_description), func.max(Alert.level),
                        func.count(), func.count().filter(blocked))
                 .where(*base).group_by(Alert.source, Alert.rule_id).order_by(func.count().desc()).limit(15)).all()]

    m = intel.Matcher.load(db)
    names = intel.source_names(db)
    talkers = []
    for r in db.execute(select(Alert.src_ip, func.count(), func.count().filter(blocked), func.max(Alert.ts),
                               func.array_agg(func.distinct(Alert.source)))
                        .where(*base, Alert.src_ip.is_not(None)).group_by(Alert.src_ip)
                        .order_by(func.count().desc()).limit(20)).all():
        ind = m.match(r[0])
        talkers.append({"ip": r[0], "count": r[1], "blocked": r[2], "last": r[3], "sources": r[4],
                        "listed_by": names.get(ind.source, ind.source) if ind else None})

    recent = [{"id": a.id, "ts": a.ts, "source": a.source, "severity": a.severity, "level": a.level,
               "rule_id": a.rule_id, "rule": a.rule_description, "device": a.agent_name, "src_ip": a.src_ip,
               "flow": a.location, "blocked": bool(b)}
              for a, b in db.execute(select(Alert, blocked.label("blocked")).where(*base)
                                     .order_by(Alert.ts.desc()).limit(50)).all()]
    return {"hours": hours, "devices": devices, "totals": totals, "rules": rules, "talkers": talkers,
            "recent": recent}
