"""Endpoint Security page: Wazuh and SentinelOne agents (health, coverage) and SentinelOne threats.

Shows activity even when there are no threats: each connector's last pass, how many agents it read and how many
threats it found, so "connected but quiet" is visible as such.
"""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..db import get_db
from ..deps import Principal, require
from ..models import Alert, ConnectorStatus, Endpoint, Integration
from .system import connector_state

router = APIRouter(prefix="/endpoints", tags=["endpoints"])
SOURCES = {"wazuh": "Wazuh", "sentinelone": "SentinelOne"}
STALE = timedelta(days=7)


def _short(name: str | None) -> str:
    return (name or "").split(".")[0].strip().lower()


@router.get("/summary")
def summary(days: int = Query(30, ge=1, le=90), p: Principal = Depends(require("incidents.read")),
            db: Session = Depends(get_db)):
    now = datetime.now(UTC)
    since = now - timedelta(days=days)
    agents = db.execute(select(Endpoint).order_by(Endpoint.name)).scalars().all()
    connectors = []
    for name, label in SOURCES.items():
        row = db.get(Integration, name)
        st = db.get(ConnectorStatus, name)
        d = (st.detail or {}) if st else {}
        state, why = connector_state(db, name, now)
        mine = [a for a in agents if a.source == name]
        threats = db.execute(select(func.count()).select_from(Alert).where(
            Alert.source == name, Alert.ts >= since)).scalar_one() if name == "sentinelone" else None
        connectors.append({
            "source": name, "label": label, "state": state, "problem": why,
            "configured": bool(row and row.secret_fields) or st is not None,
            "enabled": bool(row is None or row.enabled),
            "last_success": st.last_success if st else None, "last_attempt": st.last_attempt if st else None,
            "agents": len(mine), "active": sum(1 for a in mine if a.status == "active"),
            "stale": sum(1 for a in mine if a.last_seen and now - a.last_seen > STALE),
            "agents_updated": max((a.updated_at for a in mine), default=None),
            "threats": threats, "threats_last_pass": d.get("threats_read"), "new_last_pass": d.get("new_alerts"),
            "console": d.get("console")})
    by_host: dict[str, set[str]] = {}
    for a in agents:
        by_host.setdefault(_short(a.name), set()).add(a.source)
    have = {a.source for a in agents}
    coverage = None
    if {"wazuh", "sentinelone"} <= have:
        coverage = {"both": sum(1 for s in by_host.values() if len(s) == 2),
                    "wazuh_only": sorted(h for h, s in by_host.items() if s == {"wazuh"})[:200],
                    "sentinelone_only": sorted(h for h, s in by_host.items() if s == {"sentinelone"})[:200]}
    threats = [{"id": a.id, "ts": a.ts, "severity": a.severity, "rule": a.rule_description, "host": a.agent_name,
                "ip": a.agent_ip, "status": ((a.raw or {}).get("threatInfo") or {}).get("mitigationStatus"),
                "file": a.location}
               for a in db.execute(select(Alert).where(Alert.source == "sentinelone", Alert.ts >= since)
                                   .order_by(Alert.ts.desc()).limit(200)).scalars()]
    return {
        "days": days, "connectors": connectors, "coverage": coverage, "threats": threats,
        "agents": [{"source": a.source, "name": a.name, "ip": a.ip, "os": a.os, "status": a.status,
                    "version": a.version, "groups": a.groups or [], "last_seen": a.last_seen,
                    "stale": bool(a.last_seen and now - a.last_seen > STALE)} for a in agents[:5000]],
    }
