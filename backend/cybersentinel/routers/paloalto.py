"""Palo Alto page: what the Palo Alto connector copied from the firewall's logs, and the device state it read."""

from collections import Counter
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import intel, noise
from ..connectors.paloalto import GP_FAIL, GP_OK, NAME
from ..db import get_db
from ..deps import Principal, require
from ..incidents import blocked_sql
from ..models import Alert, ConnectorStatus, Integration

router = APIRouter(prefix="/paloalto", tags=["paloalto"])

CATEGORIES = (("ips", "IPS (exploits)", "pan-ips-%"), ("c2", "Spyware and C2", "pan-spy-%"),
              ("malware", "Malware", "pan-av-%"), ("wildfire", "WildFire verdicts", "pan-wf-%"),
              ("web", "Malicious sites", "pan-url%"), ("scan", "Scans and floods", "pan-dos-%"))


def _trend(db: Session, base: tuple, hours: int) -> list[dict]:
    step = 3600 * (1 if hours <= 24 else 3 if hours <= 72 else 6)
    bucket = func.floor(func.extract("epoch", Alert.ts) / step) * step
    counts = {int(b): n for b, n in db.execute(select(bucket, func.count()).where(*base).group_by(bucket)).all()}
    end = int(datetime.now(UTC).timestamp()) // step * step
    return [{"ts": datetime.fromtimestamp(t, UTC).isoformat(), "value": counts.get(t, 0)}
            for t in (end - i * step for i in range(hours * 3600 // step - 1, -1, -1))]


@router.get("/summary")
def summary(hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("incidents.read")),
            db: Session = Depends(get_db)):
    now = datetime.now(UTC)
    since = now - timedelta(hours=hours)
    base = (Alert.source == NAME, Alert.ts >= since, noise.visible())
    blocked = blocked_sql()
    row = Integration.find(db, NAME)
    st = ConnectorStatus.find(db, NAME)
    d = (st.detail or {}) if st else {}
    device = {"configured": bool(row and row.secret_fields), "enabled": bool(row and row.enabled),
              "last_success": st.last_success if st else None, "last_error": st.last_error if st else None,
              "device": d.get("device"), "address": d.get("address"), "unavailable": d.get("unavailable") or [],
              "snapshot": d.get("snapshot"), "clock_offset": d.get("clock_offset")}

    def n(*where) -> int:
        return db.execute(select(func.count()).select_from(Alert).where(*base, *where)).scalar_one()
    total, n_blocked = db.execute(select(func.count(), func.count().filter(blocked)).where(*base)).one()
    categories = [{"key": k, "label": label, "count": n(Alert.rule_id.like(pat)),
                   "allowed": n(Alert.rule_id.like(pat), ~blocked)} for k, label, pat in CATEGORIES]
    kpis = {"alerts": total, "blocked": n_blocked, "critical": n(Alert.severity == "critical"),
            "high": n(Alert.severity == "high"), "gp_failed": n(Alert.rule_id == "pan-gp-login-fail"),
            "auth_failed": n(Alert.rule_id == "pan-auth-fail"),
            "gp_ok_after_fail": n(Alert.rule_id == GP_OK), "config_changes": n(Alert.rule_id == "pan-config-change")}

    rules = [{"rule_id": r[0], "description": r[1], "level": r[2], "count": r[3], "blocked": r[4], "last": r[5]}
             for r in db.execute(select(Alert.rule_id, func.max(Alert.rule_description), func.max(Alert.level),
                                        func.count(), func.count().filter(blocked), func.max(Alert.ts))
                                 .where(*base, ~Alert.rule_groups.any("admin"))
                                 .group_by(Alert.rule_id).order_by(func.count().desc()).limit(20)).all()]

    m = intel.Matcher.load(db)
    names = intel.source_names(db)
    sources = []
    q = select(Alert.src_ip, func.count(), func.count().filter(blocked), func.max(Alert.ts)).where(
        *base, Alert.src_ip.is_not(None)).group_by(Alert.src_ip).order_by(func.count().desc()).limit(15)
    for ip, c, b, last in db.execute(q).all():
        ind = m.match(ip)
        sources.append({"ip": ip, "count": c, "blocked": b, "last": last,
                        "listed_by": names.get(ind.source, ind.source) if ind else None})

    gp_rows = db.execute(select(Alert).where(*base, Alert.rule_id.in_(GP_FAIL)).order_by(Alert.ts.desc())
                         .limit(2000)).scalars().all()
    gp = {"failed": len(gp_rows),
          "sources": [{"value": v, "count": c}
                      for v, c in Counter(a.src_ip for a in gp_rows if a.src_ip).most_common(8)],
          "users": [{"value": v, "count": c} for v, c in Counter(
              str((a.raw or {}).get("srcuser") or (a.raw or {}).get("user") or "") for a in gp_rows
              if (a.raw or {}).get("srcuser") or (a.raw or {}).get("user")).most_common(8)]}

    admin = []
    for a in db.execute(select(Alert).where(*base, Alert.rule_groups.any("admin")).order_by(Alert.ts.desc())
                        .limit(50)).scalars():
        r = a.raw or {}
        admin.append({"id": a.id, "ts": a.ts, "severity": a.severity, "rule_id": a.rule_id, "rule": a.rule_description,
                      "admin": r.get("admin") or r.get("srcuser"), "client": r.get("client"), "from": a.src_ip,
                      "command": r.get("cmd"), "path": r.get("path"), "result": r.get("result")})

    recent = [{"id": a.id, "ts": a.ts, "severity": a.severity, "rule_id": a.rule_id, "rule": a.rule_description,
               "src_ip": a.src_ip, "flow": a.location, "user": (a.raw or {}).get("srcuser") or None,
               "app": (a.raw or {}).get("app"), "policy": (a.raw or {}).get("rule"),
               "action": (a.raw or {}).get("action"),
               "blocked": bool(b)}
              for a, b in db.execute(select(Alert, blocked.label("b")).where(*base, ~Alert.rule_groups.any("admin"))
                                     .order_by(Alert.ts.desc()).limit(50)).all()]
    return {"hours": hours, "device": device, "kpis": kpis, "categories": categories, "rules": rules,
            "sources": sources, "globalprotect": gp, "admin": admin, "recent": recent,
            "trend": _trend(db, base, hours)}
