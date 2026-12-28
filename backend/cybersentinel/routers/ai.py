"""AI assistance (modules 5 and 6): incident summaries, knowledge questions, runbooks, the AI audit trail."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .. import ai, ai_digest, analyst, audit, integrations, investigation, knowledge, runbooks
from ..config import get_settings
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import AiRequest, Customer, Incident, KnowledgeDoc
from ..schemas import AiQuestionIn, KnowledgeDocIn, RunbookDraftIn

router = APIRouter(tags=["ai"])

MAX_RUNNING = 3   # CPU inference: Ollama answers one request at a time; more would only queue


def _out(r: AiRequest, full: bool = False) -> dict:
    d = {"id": r.id, "created_at": r.created_at, "finished_at": r.finished_at, "username": r.username,
         "purpose": r.purpose, "object_type": r.object_type, "object_id": r.object_id, "status": r.status,
         "model": r.model, "response": r.response, "error": r.error, "prompt_tokens": r.prompt_tokens,
         "completion_tokens": r.completion_tokens, "duration_ms": r.duration_ms, "trigger": r.trigger,
         "refs": r.refs or [], "provider": r.provider or "local"}
    if full:
        d |= {"prompt": r.prompt, "prompt_sha256": r.prompt_sha256}
    return d


def _one_customer(db: Session, p: Principal) -> None:
    """An answer, briefing or report summary is written for one customer, from that customer's data, and stored
    as that customer's. Provider staff looking at all customers choose one first."""
    if p.customer_id is None and len(integrations.customer_ids(db)) > 1:
        raise Problem(409, "Choose an organisation first: the AI writes this for one organisation, from its own data")


def _expire_stale(db: Session) -> None:
    if ai.fail_stale(db, get_settings().ai_timeout_seconds + 120):
        db.commit()


@router.get("/ai/status")
def ai_status(p: Principal = Depends(require("dashboard.read"))):
    return ai.status()


@router.post("/incidents/{iid}/ai-summary", status_code=202)
def request_incident_summary(iid: int, request: Request, tasks: BackgroundTasks,
                             p: Principal = Depends(require("ai.investigate")), db: Session = Depends(get_db)):
    inc = db.get(Incident, iid)
    if inc is None:
        raise Problem(404, "Incident not found")
    _expire_stale(db)
    running = db.execute(select(AiRequest).where(
        AiRequest.object_type == "incident", AiRequest.object_id == str(iid),
        AiRequest.purpose == ai.PURPOSE_INCIDENT_SUMMARY, AiRequest.status == "running")).scalars().first()
    if running:
        return _out(running)
    if db.execute(select(func.count()).select_from(AiRequest)
                  .where(AiRequest.status == "running")).scalar_one() >= MAX_RUNNING:
        raise Problem(429, "The local model is busy with other requests; try again in a minute")
    st = ai.status()
    if not st["available"]:
        raise Problem(409, f"AI is not available: {st['detail']}")
    prompt, refs = ai.incident_prompt(db, inc)
    row = ai.start(db, user_id=p.user.id, username=p.user.username, purpose=ai.PURPOSE_INCIDENT_SUMMARY,
                   object_type="incident", object_id=str(iid), prompt=prompt, refs=refs, alert_count=inc.alert_count,
                   customer=inc.customer_id)
    audit.record(db, "ai.request", actor_id=p.user.id, actor=p.user.username, object_type="incident",
                 object_id=str(iid), ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details={"ai_request_id": row.id, "purpose": row.purpose, "prompt_sha256": row.prompt_sha256,
                          "prompt_chars": len(row.prompt)})
    db.commit()
    tasks.add_task(ai.run, row.id)
    return _out(row)


@router.get("/incidents/{iid}/ai-summary")
def latest_incident_summary(iid: int, p: Principal = Depends(require("incidents.read")),
                            db: Session = Depends(get_db)):
    """The latest AI summary for an incident (or null). Anyone who can read the incident can read it."""
    _expire_stale(db)
    r = db.execute(select(AiRequest).where(
        AiRequest.object_type == "incident", AiRequest.object_id == str(iid),
        AiRequest.purpose == ai.PURPOSE_INCIDENT_SUMMARY).order_by(AiRequest.id.desc()).limit(1)).scalars().first()
    return _out(r) if r else None


@router.post("/incidents/{iid}/ai-investigation", status_code=202)
def request_investigation_writeup(iid: int, request: Request, tasks: BackgroundTasks,
                                  p: Principal = Depends(require("ai.investigate")), db: Session = Depends(get_db)):
    """The local AI writes up the automatic investigation (timeline, chains, checklist). Advice only."""
    inc = db.get(Incident, iid)
    if inc is None:
        raise Problem(404, "Incident not found")
    _expire_stale(db)
    running = db.execute(select(AiRequest).where(
        AiRequest.object_type == "incident", AiRequest.object_id == str(iid),
        AiRequest.purpose == investigation.PURPOSE, AiRequest.status == "running")).scalars().first()
    if running:
        return _out(running)
    if db.execute(select(func.count()).select_from(AiRequest)
                  .where(AiRequest.status == "running")).scalar_one() >= MAX_RUNNING:
        raise Problem(429, "The local model is busy with other requests; try again in a minute")
    st = ai.status()
    if not st["available"]:
        raise Problem(409, f"AI is not available: {st['detail']}")
    result = investigation.investigate(db, inc)
    row = ai.start(db, user_id=p.user.id, username=p.user.username, purpose=investigation.PURPOSE,
                   object_type="incident", object_id=str(iid), prompt=investigation.prompt(inc, result),
                   alert_count=inc.alert_count, customer=inc.customer_id)
    audit.record(db, "ai.request", actor_id=p.user.id, actor=p.user.username, object_type="incident",
                 object_id=str(iid), ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details={"ai_request_id": row.id, "purpose": row.purpose, "prompt_sha256": row.prompt_sha256,
                          "prompt_chars": len(row.prompt), "checks": result["summary"],
                          "chains": [c["id"] for c in result["chains"]]})
    db.commit()
    tasks.add_task(ai.run, row.id)
    return _out(row)


@router.get("/incidents/{iid}/ai-investigation")
def latest_investigation_writeup(iid: int, p: Principal = Depends(require("incidents.read")),
                                 db: Session = Depends(get_db)):
    _expire_stale(db)
    r = db.execute(select(AiRequest).where(
        AiRequest.object_type == "incident", AiRequest.object_id == str(iid),
        AiRequest.purpose == investigation.PURPOSE).order_by(AiRequest.id.desc()).limit(1)).scalars().first()
    return _out(r) if r else None


@router.get("/ai/requests")
def list_requests(limit: int = Query(100, ge=1, le=500), p: Principal = Depends(require("audit.read")),
                  db: Session = Depends(get_db)):
    rows = db.execute(select(AiRequest).order_by(AiRequest.id.desc()).limit(limit)).scalars()
    return [_out(r) for r in rows]


@router.get("/ai/requests/{rid}")
def get_request(rid: int, p: Principal = Depends(require("audit.read")), db: Session = Depends(get_db)):
    r = db.get(AiRequest, rid)
    if r is None:
        raise Problem(404, "AI request not found")
    return _out(r, full=True)


# --- Module 6: questions to the knowledge base -------------------------------------------------------------------

@router.post("/ai/ask", status_code=202)
def ask(body: AiQuestionIn, request: Request, tasks: BackgroundTasks,
        p: Principal = Depends(require("ai.investigate")), db: Session = Depends(get_db)):
    _one_customer(db, p)
    _expire_stale(db)
    if db.execute(select(func.count()).select_from(AiRequest)
                  .where(AiRequest.status == "running")).scalar_one() >= MAX_RUNNING:
        raise Problem(429, "The local model is busy with other requests; try again in a minute")
    st = ai.status()
    if not st["available"]:
        raise Problem(409, f"AI is not available: {st['detail']}")
    allowed = analyst.allowed_for(p.permissions)
    if not st.get("embed_model") and not allowed:
        raise Problem(409, "Knowledge search needs the embedding model: run deploy step 33")
    question = body.question.strip()
    if st.get("embed_model"):        # knowledge search: past incidents, KEV, runbooks
        prompt, refs = ai.question_prompt(db, question)
    else:                            # live data only
        prompt, refs = ai._json_block("question", question) + "\n<reference_data>[]</reference_data>", []
    row = ai.start(db, user_id=p.user.id, username=p.user.username, purpose=ai.PURPOSE_QUESTION,
                   object_type=None, object_id=None, prompt=prompt, refs=refs)
    audit.record(db, "ai.request", actor_id=p.user.id, actor=p.user.username, ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None),
                 details={"ai_request_id": row.id, "purpose": row.purpose, "prompt_sha256": row.prompt_sha256,
                          "references": [r["label"] for r in refs], "live_queries_allowed": allowed})
    db.commit()
    tasks.add_task(analyst.run, row.id, allowed)
    return _out(row) | {"question": question}


def _question(r: AiRequest) -> dict:
    import json
    q = r.prompt.split("</question>", 1)[0].removeprefix("<question>\n").strip()
    try:
        q = json.loads(q)
    except ValueError:
        pass
    return _out(r) | {"question": q}


@router.get("/ai/ask")
def my_questions(p: Principal = Depends(require("ai.investigate")), db: Session = Depends(get_db)):
    _expire_stale(db)
    rows = db.execute(select(AiRequest).where(AiRequest.purpose == ai.PURPOSE_QUESTION,
                                              AiRequest.username == p.user.username)
                      .order_by(AiRequest.id.desc()).limit(20)).scalars()
    return [_question(r) for r in rows]


# --- Module 6: AI administration ------------------------------------------------------------------------------

@router.get("/ai/admin")
def ai_admin(p: Principal = Depends(require("ai.providers.manage")), db: Session = Depends(get_db)):
    s = get_settings()
    since = func.now() - text("interval '24 hours'")
    usage = db.execute(select(AiRequest.purpose, AiRequest.trigger, AiRequest.status, func.count(),
                              func.avg(AiRequest.duration_ms))
                       .where(AiRequest.created_at >= since)
                       .group_by(AiRequest.purpose, AiRequest.trigger, AiRequest.status)).all()
    return {
        "status": ai.status(),
        "settings": {"chat_model": s.ai_models or None, "embed_model": s.ai_embed_model or None,
                     "auto_summary": s.ai_auto_summary, "timeout_seconds": s.ai_timeout_seconds,
                     "external_providers": "off"},
        "knowledge": knowledge.stats(db),
        "usage_24h": [{"purpose": pu, "trigger": t, "status": st, "count": n,
                       "avg_seconds": round(float(avg) / 1000, 1) if avg else None} for pu, t, st, n, avg in usage],
        "usage_30d_by_customer": _usage_by_customer(db),
        "coverage": _coverage(db),
        "proposals_30d": _proposals(db),
        "errors": [{"id": r.id, "created_at": r.created_at, "purpose": r.purpose, "object_id": r.object_id,
                    "error": r.error, "completion_tokens": r.completion_tokens,
                    "seconds": round(r.duration_ms / 1000, 1) if r.duration_ms else None}
                   for r in db.execute(select(AiRequest).where(AiRequest.status == "error")
                                       .order_by(AiRequest.id.desc()).limit(10)).scalars()],
    }


def _usage_by_customer(db: Session) -> list[dict]:
    """AI use of the last 30 days per customer: requests, tokens and model time. A customer's session gets its own
    line only; provider staff working for all customers get one line each."""
    since = func.now() - text("interval '30 days'")
    total = lambda col: func.coalesce(func.sum(col), 0)   # noqa: E731
    rows = db.execute(select(Customer.name, func.count(), total(AiRequest.prompt_tokens),
                             total(AiRequest.completion_tokens), total(AiRequest.duration_ms))
                      .join(Customer, Customer.id == AiRequest.customer_id).where(AiRequest.created_at >= since)
                      .group_by(Customer.id, Customer.name).order_by(Customer.id)).all()
    return [{"customer": name, "requests": n, "prompt_tokens": int(pt), "completion_tokens": int(ct),
             "model_seconds": round(int(ms) / 1000)} for name, n, pt, ct, ms in rows]


def _coverage(db: Session) -> dict:
    """How much of the open work the AI has read: scored on the current evidence, summarised, proposals waiting."""
    from .. import ai_risk, incidents
    open_rows = db.execute(select(Incident).where(Incident.status.in_(incidents.OPEN))).scalars().all()
    summarised = set(db.execute(select(AiRequest.object_id).where(
        AiRequest.object_type == "incident", AiRequest.purpose == ai.PURPOSE_INCIDENT_SUMMARY,
        AiRequest.status == "ok", AiRequest.object_id.in_([str(i.id) for i in open_rows] or ["-"]))).scalars())
    return {"open": len(open_rows),
            "judged": sum(1 for i in open_rows if i.verdict),
            "scored_current": sum(1 for i in open_rows if i.verdict and i.ai_basis == ai_risk.basis(i)),
            "scored_ever": sum(1 for i in open_rows if i.ai_score is not None),
            "summarised": sum(1 for i in open_rows if str(i.id) in summarised),
            "proposals_pending": sum(1 for i in open_rows if i.ai_proposal_state == "pending"),
            "raised_by_ai": sum(1 for i in open_rows if ai_risk.held_by_ai(i))}


def _proposals(db: Session) -> dict:
    """What people did with the AI's proposals in the last 30 days (from the audit log)."""
    from ..models import AuditLog
    since = func.now() - text("interval '30 days'")
    rows = db.execute(select(AuditLog.action, func.count()).where(
        AuditLog.ts >= since, AuditLog.action.in_(("incident.ai_proposal", "incident.ai_proposal_accept",
                                                   "incident.ai_proposal_reject")))
        .group_by(AuditLog.action)).all()
    n = {a.removeprefix("incident.ai_proposal").lstrip("_") or "made": c for a, c in rows}
    return {"made": n.get("made", 0), "accepted": n.get("accept", 0), "rejected": n.get("reject", 0)}


# --- Daily SOC briefing and report executive summaries (ai_digest.py) ---------------------------------------------

def _can_start(db: Session) -> None:
    _expire_stale(db)
    if db.execute(select(func.count()).select_from(AiRequest)
                  .where(AiRequest.status == "running")).scalar_one() >= MAX_RUNNING:
        raise Problem(429, "The local model is busy with other requests; try again in a minute")
    st = ai.status()
    if not st["available"]:
        raise Problem(409, f"AI is not available: {st['detail']}")


@router.get("/ai/briefing")
def get_briefing(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """The latest daily SOC briefing (written automatically once a day when the model is idle)."""
    _expire_stale(db)
    return ai_digest.briefing_out(db) | {"enabled": get_settings().ai_enabled}


@router.post("/ai/briefing", status_code=202)
def new_briefing(request: Request, tasks: BackgroundTasks, p: Principal = Depends(require("ai.investigate")),
                 db: Session = Depends(get_db)):
    _one_customer(db, p)
    _can_start(db)
    last = ai_digest.latest(db, ai_digest.BRIEFING, "daily")
    if last is not None and last.status == "running":
        return ai_digest.briefing_out(db)
    row = ai_digest.start(db, purpose=ai_digest.BRIEFING, object_type="briefing", object_id="daily",
                          prompt=ai_digest.briefing_prompt(db), user_id=p.user.id, username=p.user.username,
                          trigger="user", ip=client_ip(request))
    db.commit()
    tasks.add_task(ai.run, row.id)
    return ai_digest.briefing_out(db)


@router.get("/reports/ai-summary")
def get_report_summary(report: str = Query(..., pattern="^(posture|activity)$"), days: int = Query(30, ge=1, le=90),
                       p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """The latest AI executive summary for a report (written within the last 7 days), or null."""
    _expire_stale(db)
    row = ai_digest.latest(db, ai_digest.REPORT, ai_digest.report_id(report, days))
    if row is not None and row.created_at < datetime.now(UTC) - timedelta(days=7):
        row = None
    return ai_digest.report_out(row)


@router.post("/reports/ai-summary", status_code=202)
def new_report_summary(request: Request, tasks: BackgroundTasks,
                       report: str = Query(..., pattern="^(posture|activity)$"), days: int = Query(30, ge=1, le=90),
                       p: Principal = Depends(require("ai.investigate")), db: Session = Depends(get_db)):
    if "incidents.read" not in p.permissions:
        raise Problem(403, "Reading this report needs incident access")
    _one_customer(db, p)
    _can_start(db)
    oid = ai_digest.report_id(report, days)
    last = ai_digest.latest(db, ai_digest.REPORT, oid)
    if last is not None and last.status == "running":
        return ai_digest.report_out(last)
    row = ai_digest.start(db, purpose=ai_digest.REPORT, object_type="report", object_id=oid,
                          prompt=ai_digest.report_prompt(db, report, days), user_id=p.user.id,
                          username=p.user.username, trigger="user", ip=client_ip(request))
    db.commit()
    tasks.add_task(ai.run, row.id)
    return ai_digest.report_out(row)


RUNBOOK_PERMS = ("ai.providers.manage", "detections.manage")   # AI administrators and SOC leads


def _doc(d: KnowledgeDoc) -> dict:
    return {"id": d.id, "title": d.title, "body": d.body, "created_by": d.created_by, "created_at": d.created_at,
            "updated_at": d.updated_at, "status": d.status, "origin": d.origin, "pattern": d.pattern,
            "source_incidents": d.source_incidents or [], "approved_by": d.approved_by, "approved_at": d.approved_at,
            "shared": d.customer_id is None}


@router.get("/ai/knowledge/docs")
def list_docs(p: Principal = Depends(require(*RUNBOOK_PERMS)), db: Session = Depends(get_db)):
    docs = db.execute(select(KnowledgeDoc).where(KnowledgeDoc.status != "rejected")
                      .order_by(KnowledgeDoc.status.desc(), KnowledgeDoc.title)).scalars()
    drafting = db.execute(select(func.count()).select_from(AiRequest).where(
        AiRequest.purpose == runbooks.PURPOSE, AiRequest.status == "running")).scalar_one()
    return {"docs": [_doc(d) for d in docs], "drafting": drafting}


def _doc_audit(db: Session, request: Request, p: Principal, action: str, d: KnowledgeDoc) -> None:
    audit.record(db, action, actor_id=p.user.id, actor=p.user.username, object_type="knowledge_doc",
                 object_id=str(d.id), ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details={"title": d.title, "length": len(d.body), "status": d.status, "origin": d.origin})


def _get_doc(db: Session, did: int) -> KnowledgeDoc:
    d = db.get(KnowledgeDoc, did)
    if d is None or d.status == "rejected":
        raise Problem(404, "Runbook not found")
    return d


def _own_doc(db: Session, did: int, p: Principal) -> KnowledgeDoc:
    """A runbook this user may change: a customer's own, or any for provider staff working for all customers. A
    shared runbook is read by every customer, so one customer does not change it for the others."""
    d = _get_doc(db, did)
    if d.customer_id is None and p.customer_id is not None:
        raise Problem(403, "This runbook is shared by all organisations; only the service provider can change it")
    return d


@router.post("/ai/knowledge/docs", status_code=201)
def add_doc(body: KnowledgeDocIn, request: Request, p: Principal = Depends(require(*RUNBOOK_PERMS)),
            db: Session = Depends(get_db)):
    now = datetime.now(UTC)
    d = KnowledgeDoc(title=body.title.strip(), body=body.body.strip(), created_by=p.user.username, status="approved",
                     origin="human", approved_by=p.user.username, approved_at=now, created_at=now, updated_at=now)
    db.add(d)
    db.flush()
    _doc_audit(db, request, p, "knowledge.doc.create", d)
    db.commit()
    return _doc(d)


@router.put("/ai/knowledge/docs/{did}")
def update_doc(did: int, body: KnowledgeDocIn, request: Request,
               p: Principal = Depends(require(*RUNBOOK_PERMS)), db: Session = Depends(get_db)):
    d = _own_doc(db, did, p)
    d.title, d.body, d.updated_at = body.title.strip(), body.body.strip(), datetime.now(UTC)
    _doc_audit(db, request, p, "knowledge.doc.update", d)
    db.commit()
    return _doc(d)


@router.post("/ai/knowledge/docs/{did}/approve")
def approve_doc(did: int, request: Request, p: Principal = Depends(require(*RUNBOOK_PERMS)),
                db: Session = Depends(get_db)):
    """A person takes responsibility for an AI draft; only then may the AI use it."""
    d = _own_doc(db, did, p)
    if d.status != "draft":
        raise Problem(409, "Only drafts can be approved")
    d.status, d.approved_by, d.approved_at = "approved", p.user.username, datetime.now(UTC)
    _doc_audit(db, request, p, "knowledge.doc.approve", d)
    db.commit()
    return _doc(d)


@router.delete("/ai/knowledge/docs/{did}", status_code=204)
def delete_doc(did: int, request: Request, p: Principal = Depends(require(*RUNBOOK_PERMS)),
               db: Session = Depends(get_db)):
    d = _own_doc(db, did, p)
    if d.origin == "ai" and d.pattern:   # keep a rejected AI draft so the worker does not draft it again
        d.status, d.updated_at = "rejected", datetime.now(UTC)
        _doc_audit(db, request, p, "knowledge.doc.reject", d)
    else:
        _doc_audit(db, request, p, "knowledge.doc.delete", d)
        db.delete(d)
    db.commit()


@router.post("/ai/knowledge/docs/draft", status_code=202)
def draft_doc(body: RunbookDraftIn, request: Request, tasks: BackgroundTasks,
              p: Principal = Depends(require(*RUNBOOK_PERMS)), db: Session = Depends(get_db)):
    """Ask the local model to draft a runbook on a title, from the closed incidents that match it."""
    st = ai.status()
    if not st["available"] or not st.get("embed_model"):
        raise Problem(409, f"AI is not available: {st['detail'] or 'the embedding model is not installed'}")
    hits = knowledge.search(db, body.title, k=runbooks.MAX_CASES, sources=("incident",), min_score=0.3)
    incs = [i for i in (db.get(Incident, int(h.ref)) for h in hits) if i is not None]
    if not incs:
        raise Problem(409, "No closed incidents with a resolution match this title yet")
    incs = [i for i in incs if i.customer_id == incs[0].customer_id]   # one customer's cases; the draft is its own
    title = body.title.strip()
    row = runbooks.start_draft(db, incs, title=title, pattern=None, username=p.user.username, user_id=p.user.id)
    db.commit()
    tasks.add_task(runbooks.finish_draft, row.id, title, None)
    return {"ai_request_id": row.id, "source_incidents": [i.id for i in incs]}
