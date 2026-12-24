"""Vulnerabilities page: per-host vulnerabilities (Wazuh vulnerability detector), CVEs that attackers use first."""

import csv
import io
from collections import defaultdict
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit, vulns
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Endpoint, FeedStatus, Vulnerability
from .identity import _cell

router = APIRouter(prefix="/vulnerabilities", tags=["vulnerabilities"])
PERM = "assessments.read"


def _hosts(db: Session) -> list[dict]:
    kev = set(vulns.kev_set(db))
    per: dict[str, dict] = defaultdict(lambda: {"critical": 0, "high": 0, "medium": 0, "low": 0, "exploited": 0,
                                                "os": None, "total": 0})
    for host, os_, sev, cve in db.execute(select(Vulnerability.host, Vulnerability.os, Vulnerability.severity,
                                                 Vulnerability.cve)).all():
        h = per[host]
        h["os"] = h["os"] or os_
        h[sev] = h.get(sev, 0) + 1
        h["total"] += 1
        h["exploited"] += cve in kev
    return sorted(({"host": k, **v} for k, v in per.items()),
                  key=lambda h: (-h["exploited"], -h["critical"], -h["high"], h["host"].lower()))


@router.get("/summary")
def summary(p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    st = FeedStatus.find(db, vulns.SOURCE)
    cves = vulns.by_cve(db)
    hosts = _hosts(db)
    scanned = {h["host"].split(".")[0].lower() for h in hosts}
    wazuh_agents = db.execute(select(func.count()).select_from(Endpoint).where(Endpoint.source == "wazuh")).scalar_one()
    sev = defaultdict(int)
    for c in cves:
        sev[c["severity"]] += 1
    return {
        "status": {"last_success": st.last_success if st else None, "last_attempt": st.last_attempt if st else None,
                   "last_error": st.last_error if st else None, "rows": st.items_total if st else 0},
        "tiles": {"cves": len(cves), "critical": sev["critical"], "high": sev["high"],
                  "exploited": sum(1 for c in cves if c["exploited"]),
                  "ransomware": sum(1 for c in cves if c["ransomware"]),
                  "hosts_affected": len(hosts), "hosts_with_exploited": sum(1 for h in hosts if h["exploited"]),
                  "hosts_scanned": len(scanned), "wazuh_agents": wazuh_agents,
                  "findings": sum(h["total"] for h in hosts)},
        "cves": cves[:1000], "hosts": hosts,
    }


@router.get("/cve/{cve}")
def cve_detail(cve: str, p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    cve = cve.upper()[:32]
    q = select(Vulnerability).where(Vulnerability.cve == cve).order_by(Vulnerability.host)
    rows = db.execute(q).scalars().all()
    if not rows:
        raise Problem(404, "Not found on any host")
    k = vulns.kev_set(db).get(cve)
    return {"cve": cve, "exploited": k is not None, "ransomware": bool(k and k.ransomware),
            "kev": {"added": k.date_added, "due": k.due_date, "product": k.product, "name": k.name} if k else None,
            "description": rows[0].description, "reference": rows[0].reference, "severity": rows[0].severity,
            "score": rows[0].score,
            "hosts": [{"host": r.host, "os": r.os, "package": r.package, "version": r.version,
                       "detected_at": r.detected_at} for r in rows]}


@router.get("/host/{host}")
def host_detail(host: str, p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    kev = vulns.kev_set(db)
    rows = db.execute(select(Vulnerability).where(Vulnerability.host == host[:128])).scalars().all()
    rank = {s: i for i, s in enumerate(reversed(vulns.SEVERITIES))}
    out = [{"cve": r.cve, "severity": r.severity, "score": r.score, "package": r.package, "version": r.version,
            "exploited": r.cve in kev, "detected_at": r.detected_at} for r in rows]
    return {"host": host, "rows": sorted(out, key=lambda r: (not r["exploited"], -rank.get(r["severity"], 0),
                                                              -(r["score"] or 0)))}


@router.get("/export.csv")
def export(request: Request, only: str = Query("all", pattern="^(all|exploited|critical)$"),
           p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    kev = vulns.kev_set(db)
    q = select(Vulnerability).order_by(Vulnerability.host, Vulnerability.cve)
    if only == "critical":
        q = q.where(Vulnerability.severity == "critical")
    rows = [r for r in db.execute(q.limit(200000)).scalars() if only != "exploited" or r.cve in kev]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Host", "OS", "CVE", "Severity", "CVSS", "Actively exploited (CISA KEV)", "Package", "Version",
                "Detected (UTC)"])
    for r in rows:
        w.writerow([_cell(r.host), _cell(r.os), _cell(r.cve), r.severity, r.score or "",
                    "yes" if r.cve in kev else "no", _cell(r.package), _cell(r.version), _cell(r.detected_at)])
    audit.record(db, "vulnerabilities.export", actor_id=p.user.id, actor=p.user.username, object_type="vulnerabilities",
                 object_id=only, ip=client_ip(request), details={"rows": len(rows)})
    db.commit()
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="vulnerabilities-{only}-{datetime.now(UTC):%Y%m%d}.csv"'})
