# ruff: noqa: E501  (CSV column lists)
"""Dark Web Monitoring detail: infostealer credentials, access for sale, leaks and mentions (imported reports and
the free infostealer domain summary). Reading needs assessments.read; importing and deleting is administrator only
and audited. Passwords in an imported report are never stored."""

import csv
import io
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, darkweb
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import DarkwebImport, DarkwebRecord
from ..schemas import In
from .identity import _cell

router = APIRouter(prefix="/darkweb", tags=["darkweb"])
READ = "assessments.read"
MANAGE = "connectors.manage"


class ImportIn(In):
    filename: str = Field(min_length=1, max_length=200)
    label: str | None = Field(default=None, max_length=120)
    content: str = Field(min_length=1, max_length=darkweb.MAX_BYTES)


def own_domains(db: Session) -> set[str]:
    """Domains set on the dark web integrations (and, failing that, the Microsoft 365 tenant's own domains)."""
    from .. import exposure
    from .. import integrations as ig
    from ..models import ConnectorStatus
    doms: set[str] = set()
    for r in ig.added(db):
        if r.template in (*exposure.KINDS, "hudsonrock"):
            doms |= set(exposure.domains(ig.settings(db, r.name)))
    if not doms:
        st = ConnectorStatus.find(db, "m365")
        doms = set((((st.detail or {}).get("activity") or {}).get("domains") or []) if st else [])
    return {d.lower() for d in doms if "onmicrosoft.com" not in d}


@router.get("/detail")
def detail(p: Principal = Depends(require(READ)), db: Session = Depends(get_db)):
    from .. import exposure
    from .. import integrations as ig
    imports = db.execute(select(DarkwebImport).order_by(DarkwebImport.imported_at.desc())).scalars().all()
    prog = []
    for r in ig.added(db):
        if r.template == "hudsonrock":
            st = ig.settings(db, r.name)
            prog.append({**darkweb.progress(db, r.name, exposure.domains(st), st), "enabled": r.enabled})
    return {**darkweb.overview(db), "own_domains": sorted(own_domains(db)), "progress": prog,
            "imports": [{"id": i.id, "filename": i.filename, "label": i.label, "by": i.imported_by,
                         "at": i.imported_at, "rows": i.rows, "accepted": i.accepted, "skipped": i.skipped}
                        for i in imports]}


@router.get("/records")
def records(kind: str | None = Query(None, pattern="^(stealer_log|for_sale|breach|mention)$"),
            account: str | None = Query(None, max_length=256), q: str | None = Query(None, max_length=100),
            p: Principal = Depends(require(READ)), db: Session = Depends(get_db)):
    s = select(DarkwebRecord).where(DarkwebRecord.kind.not_in(("domain_summary", "email_clean")))
    if kind:
        s = s.where(DarkwebRecord.kind == kind)
    if account is not None:
        s = s.where(DarkwebRecord.account == account.lower())
    if q:
        like = f"%{q.lower()}%"
        s = s.where(DarkwebRecord.account.like(like) | DarkwebRecord.site_host.like(like)
                    | DarkwebRecord.machine.ilike(like))
    rows = db.execute(s.order_by(DarkwebRecord.infected_at.desc().nulls_last(), DarkwebRecord.id).limit(5000)).scalars()
    return {"records": [darkweb.record_dict(r) for r in rows]}


@router.post("/import", status_code=201)
def import_report(body: ImportIn, request: Request, p: Principal = Depends(require(MANAGE)),
                  db: Session = Depends(get_db)):
    own = own_domains(db)
    try:
        imp = darkweb.import_report(db, body.content, body.filename, body.label, p.user.username, own)
    except (ValueError, UnicodeError) as e:
        db.rollback()
        raise Problem(422, f"Could not read the report: {str(e)[:200]}") from None
    if not imp.accepted:
        db.rollback()
        raise Problem(422, "No usable rows: the report needs columns such as email or login, url or site, and "
                           "infection date" + (f", for accounts or sites of {', '.join(sorted(own))}" if own else ""))
    audit.record(db, "darkweb.import", actor_id=p.user.id, actor=p.user.username, object_type="darkweb_import",
                 object_id=str(imp.id), ip=client_ip(request),
                 details={"filename": imp.filename, "rows": imp.rows, "accepted": imp.accepted, "skipped": imp.skipped})
    db.commit()
    return {"id": imp.id, "rows": imp.rows, "accepted": imp.accepted, "skipped": imp.skipped}


@router.delete("/import/{import_id}", status_code=204)
def delete_import(import_id: int, request: Request, p: Principal = Depends(require(MANAGE)),
                  db: Session = Depends(get_db)):
    imp = db.get(DarkwebImport, import_id)
    if imp is None:
        raise Problem(404, "No such import")
    db.query(DarkwebRecord).filter(DarkwebRecord.import_id == import_id).delete()
    db.delete(imp)
    audit.record(db, "darkweb.import_delete", actor_id=p.user.id, actor=p.user.username, object_type="darkweb_import",
                 object_id=str(import_id), ip=client_ip(request), details={"filename": imp.filename})
    db.commit()
    return Response(status_code=204)


@router.get("/compromised.csv")
def compromised_csv(request: Request, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)):
    rows = darkweb.infections(db)
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Account", "Severity", "Compromised (UTC)", "Age (days)", "Computer", "Operating system", "Malware path",
                "Antivirus", "IP (masked)", "Work logins on computer", "Personal logins on computer",
                "Top logins (masked)", "Top passwords (masked)", "Active in Microsoft 365 (30 days)",
                "Failed sign-ins (30 days)", "Site"])
    for r in rows:
        w.writerow([_cell(r["account"]), r["severity"], _cell(r["infected_at"]), r["age_days"] if r["age_days"] is not None else "",
                    _cell(r["machine"]), _cell(r["os"]), _cell(r["malware_path"]), _cell(", ".join(r["antivirus"])),
                    _cell(r["ip"]), r["corporate_logins"] if r["corporate_logins"] is not None else "",
                    r["personal_logins"] if r["personal_logins"] is not None else "", _cell(" ".join(r["top_logins"])),
                    _cell(" ".join(r["top_passwords"])), _cell(r["m365_active"]), r["failed_signins_30d"],
                    _cell(r["site"] or r["site_host"])])
    audit.record(db, "darkweb.export", actor_id=p.user.id, actor=p.user.username, object_type="darkweb",
                 object_id="compromised", ip=client_ip(request), details={"rows": len(rows)})
    db.commit()
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="compromised-{datetime.now(UTC):%Y%m%d}.csv"'})


@router.get("/export.csv")
def export(request: Request, p: Principal = Depends(require(READ)), db: Session = Depends(get_db)):
    rows = db.execute(select(DarkwebRecord).where(DarkwebRecord.kind.not_in(("domain_summary", "email_clean")))
                      .order_by(DarkwebRecord.account, DarkwebRecord.site_host).limit(100000)).scalars().all()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["Type", "Severity", "Account", "Site", "Kind of site", "Infected (UTC)", "Computer", "IP", "Found on",
                "Status", "Password in report"])
    for r in rows:
        w.writerow([r.kind, r.severity, _cell(r.account), _cell(r.site), r.category, _cell(r.infected_at),
                    _cell(r.machine), _cell(r.ip), _cell(r.venue), _cell(r.status), _cell(r.password_included)])
    audit.record(db, "darkweb.export", actor_id=p.user.id, actor=p.user.username, object_type="darkweb",
                 object_id="all", ip=client_ip(request), details={"rows": len(rows)})
    db.commit()
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8", headers={
        "Content-Disposition": f'attachment; filename="darkweb-{datetime.now(UTC):%Y%m%d}.csv"'})
