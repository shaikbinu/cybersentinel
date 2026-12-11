# ruff: noqa: E501  (catalogue text)
"""Reports: the catalogue behind the Reports page, the full security posture report (every area the console
monitors, a rating, impact and remediation), the SOC activity report for a period and the incidents CSV export.
Opening a report or downloading an export is audited because they list accounts and hosts."""

import csv
import io
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import activity, audit, incidents, posture
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..models import AdAssessment, AdComputer, AuditLog, DarkwebRecord, Incident, Vulnerability
from .identity import _cell

router = APIRouter(prefix="/reports", tags=["reports"])

# One entry per report or export the console offers. "audit" is the (action, object_id) written when it is
# generated, so the page can show when and by whom it was last produced. object_id None = any.
CATALOGUE: list[dict] = [
    {"key": "posture", "group": "Executive", "format": "pdf", "title": "Security posture report",
     "description": "Every monitored area with a score and grade, what to fix first, impact and remediation steps.",
     "href": "/report/posture", "permission": "incidents.read", "audit": ("report.posture", "posture")},
    {"key": "activity", "group": "Executive", "format": "pdf", "title": "SOC activity report",
     "description": "Incidents opened and resolved over a period, time to resolve, verdicts, top rules, assets, addresses and ATT&CK techniques.",
     "href": "/report/activity", "permission": "incidents.read", "audit": ("report.activity", None),
     "options": {"days": list(activity.PERIODS)}},
    {"key": "darkweb", "group": "Exposure", "format": "pdf", "title": "Dark web exposure report",
     "description": "Own accounts found in breaches, infostealer logs and dark web markets, with the steps to take.",
     "href": "/darkweb/report", "permission": "assessments.read", "audit": None},
    {"key": "ad_deep", "group": "Identity", "format": "pdf", "title": "Active Directory deep assessment",
     "description": "Takeover paths, AD CS weaknesses and exposure settings from the last deep assessment. Printed from the Active Directory page.",
     "href": "/ad", "permission": "assessments.read", "audit": None},
    {"key": "incidents_csv", "group": "Operations", "format": "csv", "title": "Incidents",
     "description": "Every incident opened in the period with verdict, asset, address, ATT&CK, owner and resolution.",
     "href": "/api/v1/reports/incidents.csv", "permission": "incidents.read", "audit": ("report.export", "incidents"),
     "options": {"days": [7, 30, 90, 365], "status": ["all", "open", "closed"]}},
    {"key": "vulnerabilities_csv", "group": "Exposure", "format": "csv", "title": "Vulnerabilities",
     "description": "Vulnerable packages per host with CVSS and the CISA known-exploited flag.",
     "href": "/api/v1/vulnerabilities/export.csv", "permission": "assessments.read", "audit": ("vulnerabilities.export", None),
     "options": {"only": ["all", "exploited", "critical"]}},
    {"key": "darkweb_csv", "group": "Exposure", "format": "csv", "title": "Dark web records",
     "description": "All dark web findings for own accounts and sites. Passwords are never included.",
     "href": "/api/v1/darkweb/export.csv", "permission": "assessments.read", "audit": ("darkweb.export", "all")},
    {"key": "compromised_csv", "group": "Exposure", "format": "csv", "title": "Compromised computers (infostealer)",
     "description": "Accounts whose credentials were stolen from an infected computer, with masked details and Microsoft 365 activity.",
     "href": "/api/v1/darkweb/compromised.csv", "permission": "assessments.read", "audit": ("darkweb.export", "compromised")},
    {"key": "failed_signins_csv", "group": "Identity", "format": "csv", "title": "Failed Microsoft 365 sign-ins",
     "description": "Every failed sign-in in the window: account, address, country and reason.",
     "href": "/api/v1/identity/failed-signins?format=csv", "permission": "assessments.read", "audit": ("identity.export", "failed-signins"),
     "options": {"days": [7, 14, 30]}},
    {"key": "ad_gaps_csv", "group": "Operations", "format": "csv", "title": "Computers without endpoint protection",
     "description": "Active Directory computers in use with no SentinelOne or Wazuh agent.",
     "href": "/api/v1/endpoints/ad-gaps.csv", "permission": "incidents.read", "audit": ("endpoints.export", None),
     "options": {"agent": ["sentinelone", "wazuh"]}},
]

REPORT_ACTIONS = sorted({e["audit"][0] for e in CATALOGUE if e["audit"]})


def _ready(db: Session, key: str) -> tuple[bool, str | None]:
    """Whether there is anything to put in the report yet, and why not."""
    from .system import connector_state

    def count(model, *where) -> int:
        return db.execute(select(func.count()).select_from(model).where(*where)).scalar_one()

    if key in ("darkweb", "darkweb_csv", "compromised_csv"):
        n = count(DarkwebRecord, DarkwebRecord.kind.not_in(("domain_summary", "email_clean")))
        return (n > 0, None if n else "No dark web findings yet")
    if key == "vulnerabilities_csv":
        n = count(Vulnerability)
        return (n > 0, None if n else "No vulnerability scan results yet")
    if key == "ad_deep":
        n = count(AdAssessment, AdAssessment.kind == "deep", AdAssessment.status == "done")
        return (n > 0, None if n else "No deep assessment has been run")
    if key == "ad_gaps_csv":
        n = count(AdComputer)
        return (n > 0, None if n else "Needs an Active Directory assessment")
    if key == "failed_signins_csv":
        ok = connector_state(db, "m365", datetime.now(UTC))[0] in ("connected", "degraded")
        return (ok, None if ok else "Microsoft 365 is not connected")
    return True, None


def _last(db: Session, action: str, object_id: str | None) -> dict | None:
    q = select(AuditLog.ts, AuditLog.actor).where(AuditLog.action == action, AuditLog.outcome == "success")
    if object_id is not None:
        q = q.where(AuditLog.object_id == object_id)
    row = db.execute(q.order_by(AuditLog.id.desc()).limit(1)).first()
    return {"at": row.ts, "by": row.actor} if row else None


@router.get("")
def catalogue(p: Principal = Depends(require("reports.read")), db: Session = Depends(get_db)):
    """The reports and exports this user can open, whether each has data yet, and when it was last generated.
    Recent report activity: everyone's with audit.read, otherwise the user's own."""
    out = []
    for e in CATALOGUE:
        allowed = e["permission"] in p.permissions
        ready, note = _ready(db, e["key"]) if allowed else (False, None)
        out.append({k: v for k, v in e.items() if k != "audit"} | {
            "available": allowed, "ready": ready, "note": note,
            "last": _last(db, *e["audit"]) if allowed and e["audit"] else None})
    q = select(AuditLog).where(AuditLog.action.in_(REPORT_ACTIONS), AuditLog.outcome == "success")
    everyone = "audit.read" in p.permissions
    if not everyone:
        q = q.where(AuditLog.actor_id == p.user.id)
    recent = db.execute(q.order_by(AuditLog.id.desc()).limit(15)).scalars().all()
    return {"reports": out, "scope": "all" if everyone else "own",
            "recent": [{"ts": r.ts, "actor": r.actor, "action": r.action, "object_id": r.object_id,
                        "details": r.details or {}} for r in recent]}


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


@router.get("/activity")
def activity_report(request: Request, days: int = Query(30, ge=1, le=90),
                    p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    from .darkweb import own_domains
    out = activity.build(db, days)
    out["organisation"] = sorted(own_domains(db))
    audit.record(db, "report.activity", actor_id=p.user.id, actor=p.user.username, object_type="report",
                 object_id=f"activity-{days}d", ip=client_ip(request),
                 details={"days": days, "opened": out["totals"]["opened"], "closed": out["totals"]["closed"]})
    db.commit()
    return out


@router.get("/incidents.csv")
def incidents_csv(request: Request, days: int = Query(30, ge=1, le=365),
                  status: str = Query("all", pattern="^(all|open|closed)$"),
                  p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(days=days)
    q = select(Incident).where(Incident.created_at >= since)
    if status == "open":
        q = q.where(Incident.status.in_(incidents.OPEN))
    elif status == "closed":
        q = q.where(Incident.status.in_(incidents.CLOSED))
    rows = db.execute(q.order_by(Incident.created_at.desc()).limit(50000)).scalars().all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["ID", "Code", "Title", "Severity", "Status", "Verdict", "Handled automatically", "Asset or account",
                "Endpoint", "Source IP", "MITRE ATT&CK", "Alerts", "First seen (UTC)", "Last seen (UTC)",
                "Opened (UTC)", "Closed (UTC)", "Owner", "Resolution"])
    for i in rows:
        closed = (i.closed_at or i.updated_at) if i.status in incidents.CLOSED else None
        w.writerow([i.id, _cell(i.code), _cell(i.title), i.severity, i.status, _cell(i.verdict), _cell(bool(i.handled_auto)),
                    _cell(i.subject), _cell(i.agent_name), _cell(i.src_ip), _cell(" ".join(i.mitre_ids or [])),
                    i.alert_count, _cell(i.first_seen), _cell(i.last_seen), _cell(i.created_at), _cell(closed),
                    _cell(i.assignee), _cell(i.resolution)])
    audit.record(db, "report.export", actor_id=p.user.id, actor=p.user.username, object_type="report",
                 object_id="incidents", ip=client_ip(request), details={"days": days, "status": status, "rows": len(rows)})
    db.commit()
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="incidents-{status}-{days}d-{datetime.now(UTC):%Y%m%d}.csv"'})
