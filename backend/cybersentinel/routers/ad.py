"""Active Directory assessment results (module 7): the latest assessment with its findings, history, and a button
to run one now. Reading needs assessments.read; starting a run needs assessments.run and is audited. The collector
(cs-ad) does the work, read-only; this API never talks to a domain controller.
"""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import ad_deep, audit
from .. import integrations as ig
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import AdAssessment, AdFinding
from ..schemas import CodeIn
from ..security import decrypt_totp_secret, verify_totp

router = APIRouter(prefix="/ad", tags=["active directory"])
NAME = "active_directory"
SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _assessment(a: AdAssessment) -> dict:
    return {"id": a.id, "status": a.status, "kind": a.kind, "trigger": a.trigger, "requested_by": a.requested_by,
            "requested_at": a.requested_at, "started_at": a.started_at, "finished_at": a.finished_at,
            "domain": a.domain, "dc": a.dc, "score": a.score, "counts": a.counts or {}, "error": a.error}


def _findings(db: Session, a: AdAssessment, previous: AdAssessment | None, deep: bool | None = None) -> list[dict]:
    """Findings of one run; deep=False only the scheduled checks, deep=True only the deep-assessment areas."""
    before = {}
    if previous is not None:
        before = dict(db.execute(select(AdFinding.check_id, AdFinding.count)
                                 .where(AdFinding.assessment_id == previous.id)).all())
    rows = db.execute(select(AdFinding).where(AdFinding.assessment_id == a.id)).scalars().all()
    if deep is not None:
        rows = [f for f in rows if (f.category in ad_deep.DEEP_CATEGORIES) == deep]
    rows = sorted(rows, key=lambda f: (SEV_ORDER.get(f.severity, 9), -f.count))
    return [{"check_id": f.check_id, "category": f.category, "severity": f.severity, "title": f.title,
             "count": f.count, "summary": f.summary, "recommendation": f.recommendation, "objects": f.objects,
             "previous_count": before.get(f.check_id) if previous is not None else None} for f in rows]


def _configured(db: Session) -> dict:
    r = ig.Integration.find(db, NAME)
    st = ig.settings(db, NAME)
    secrets = set(r.secret_fields or []) if r else set()
    return {"enabled": r.enabled if r else False, "dcs": st.get("dcs") or "", "domain": st.get("domain") or "",
            "protocol": st.get("protocol") or "ldaps", "encrypted": (st.get("protocol") or "ldaps") != "ldap",
            "account_set": {"bind_user", "bind_password"} <= secrets,
            "interval_hours": st.get("interval_hours"), "stale_days": st.get("stale_days"),
            "status": ig.status(db, ig.BY_NAME[NAME], NAME)}


@router.get("/summary")
def summary(p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    """The latest completed assessment with its findings, the run in progress (if any) and the score history."""
    done = db.execute(select(AdAssessment).where(AdAssessment.status == "done")
                      .order_by(AdAssessment.finished_at.desc()).limit(2)).scalars().all()
    latest = done[0] if done else None
    active = db.execute(select(AdAssessment).where(AdAssessment.status.in_(("requested", "running")))
                        .order_by(AdAssessment.requested_at).limit(1)).scalar_one_or_none()
    last_run = db.execute(select(AdAssessment).order_by(AdAssessment.requested_at.desc()).limit(1)).scalar_one_or_none()
    history = db.execute(select(AdAssessment).order_by(AdAssessment.requested_at.desc()).limit(30)).scalars().all()
    deep = db.execute(select(AdAssessment).where(AdAssessment.status == "done", AdAssessment.kind == "deep")
                      .order_by(AdAssessment.finished_at.desc()).limit(2)).scalars().all()
    return {"config": _configured(db),
            "latest": _assessment(latest) if latest else None,
            "findings": _findings(db, latest, done[1] if len(done) > 1 else None, deep=False) if latest else [],
            "deep": _assessment(deep[0]) if deep else None,
            "deep_findings": _findings(db, deep[0], deep[1] if len(deep) > 1 else None, deep=True) if deep else [],
            "active": _assessment(active) if active else None,
            "last_run": _assessment(last_run) if last_run else None,
            "history": [_assessment(a) for a in history]}


@router.get("/assessments/{assessment_id}")
def assessment(assessment_id: int, p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    a = db.get(AdAssessment, assessment_id)
    if a is None:
        raise Problem(404, "Assessment not found")
    prev = db.execute(select(AdAssessment).where(AdAssessment.status == "done", AdAssessment.id < a.id)
                      .order_by(AdAssessment.id.desc()).limit(1)).scalar_one_or_none()
    return {**_assessment(a), "findings": _findings(db, a, prev)}


@router.post("/assessments", status_code=202)
def run_now(request: Request, p: Principal = Depends(require("assessments.run")), db: Session = Depends(get_db)):
    cfg = _configured(db)
    if not cfg["dcs"] or not cfg["account_set"]:
        raise Problem(409, "Set up Active Directory on the Integrations page first (domain controllers and the "
                           "service account)")
    if not cfg["enabled"]:
        raise Problem(409, "Active Directory is switched off on the Integrations page")
    busy = db.execute(select(AdAssessment).where(AdAssessment.status.in_(("requested", "running")))
                      .limit(1)).scalar_one_or_none()
    if busy is not None:
        raise Problem(409, "An assessment is already queued or running")
    a = AdAssessment(status="requested", trigger="user", requested_by=p.user.username, requested_at=datetime.now(UTC))
    db.add(a)
    db.flush()
    audit.record(db, "ad.assessment_requested", actor_id=p.user.id, actor=p.user.username,
                 object_type="ad_assessment", object_id=str(a.id), ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None), details={})
    db.commit()
    return _assessment(a)


DEEP_SCOPE = [
    "Who can take over the domain: owner and permissions of the domain object, AdminSDHolder, the Domain Controllers "
    "OU, the administrator groups and the group policies linked to the domain or the domain controllers; accounts "
    "with DCSync (replication) rights",
    "Certificate Services: published templates that any user can abuse (ESC1, ESC2, ESC3, ESC9), templates and CA "
    "objects that non-administrators can change (ESC4, ESC5, ESC7)",
    "Exposure: anonymous LDAP access, Pre-Windows 2000 group, passwords in readable attributes (presence only), "
    "DnsAdmins, permanent forest administrators, duplicate SPNs",
    "Plus all scheduled checks",
]
DEEP_SAFE = [
    "Read-only: LDAP searches with the read-only service account; nothing in the directory is changed",
    "Nothing is tried: no sign-in attempts, no password guessing, no account lockouts, no exploit",
    "Secrets are never read: no password hashes, LAPS passwords or attribute values that hold passwords",
]


@router.get("/deep/scope")
def deep_scope(p: Principal = Depends(require("connectors.manage")), db: Session = Depends(get_db)):
    cfg = _configured(db)
    return {"domain": cfg["domain"], "dcs": cfg["dcs"], "protocol": cfg["protocol"], "account_set": cfg["account_set"],
            "covers": DEEP_SCOPE, "safety": DEEP_SAFE}


@router.post("/deep", status_code=202)
def run_deep(body: CodeIn, request: Request, p: Principal = Depends(require("connectors.manage")),
             db: Session = Depends(get_db)):
    """On-demand deep assessment: administrator only, a fresh authentication code for every run, audited."""
    cfg = _configured(db)
    if not cfg["dcs"] or not cfg["account_set"]:
        raise Problem(409, "Set up Active Directory on the Integrations page first")
    if not cfg["enabled"]:
        raise Problem(409, "Active Directory is switched off on the Integrations page")
    if db.execute(select(AdAssessment).where(AdAssessment.status.in_(("requested", "running")))
                  .limit(1)).scalar_one_or_none() is not None:
        raise Problem(409, "An assessment is already queued or running")
    u = p.user
    step = verify_totp(decrypt_totp_secret(u.totp_secret_enc, str(u.id)), body.code, u.totp_last_step) \
        if u.totp_secret_enc else None
    ctx = {"actor_id": u.id, "actor": u.username, "object_type": "ad_assessment", "ip": client_ip(request),
           "trace_id": getattr(request.state, "trace_id", None)}
    if step is None:
        audit.record(db, "ad.deep_assessment_requested", outcome="failure",
                     details={"reason": "invalid MFA code"}, **ctx)
        db.commit()
        raise Problem(401, "Invalid authentication code")
    u.totp_last_step = step
    a = AdAssessment(status="requested", kind="deep", trigger="user", requested_by=u.username,
                     requested_at=datetime.now(UTC))
    db.add(a)
    db.flush()
    audit.record(db, "ad.deep_assessment_requested", object_id=str(a.id),
                 details={"mfa": True, "domain": cfg["domain"], "dcs": cfg["dcs"], "scope": DEEP_SCOPE}, **ctx)
    db.commit()
    return _assessment(a)
