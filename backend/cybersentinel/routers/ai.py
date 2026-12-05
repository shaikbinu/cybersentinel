"""AI assistance (module 5): local-model incident summaries through the AI Gateway, and the AI audit trail."""

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from .. import ai, audit, knowledge
from ..config import get_settings
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import AiRequest, Incident, KnowledgeDoc
from ..schemas import AiQuestionIn, KnowledgeDocIn

router = APIRouter(tags=["ai"])

MAX_RUNNING = 3   # CPU inference: Ollama answers one request at a time; more would only queue


def _out(r: AiRequest, full: bool = False) -> dict:
    d = {"id": r.id, "created_at": r.created_at, "finished_at": r.finished_at, "username": r.username,
         "purpose": r.purpose, "object_type": r.object_type, "object_id": r.object_id, "status": r.status,
         "model": r.model, "response": r.response, "error": r.error, "prompt_tokens": r.prompt_tokens,
         "completion_tokens": r.completion_tokens, "duration_ms": r.duration_ms, "trigger": r.trigger,
         "refs": r.refs or []}
    if full:
        d |= {"prompt": r.prompt, "prompt_sha256": r.prompt_sha256}
    return d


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
                   object_type="incident", object_id=str(iid), prompt=prompt, refs=refs, alert_count=inc.alert_count)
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
    _expire_stale(db)
    if db.execute(select(func.count()).select_from(AiRequest)
                  .where(AiRequest.status == "running")).scalar_one() >= MAX_RUNNING:
        raise Problem(429, "The local model is busy with other requests; try again in a minute")
    st = ai.status()
    if not st["available"]:
        raise Problem(409, f"AI is not available: {st['detail']}")
    if not st.get("embed_model"):
        raise Problem(409, "Knowledge search needs the embedding model: run deploy step 33")
    prompt, refs = ai.question_prompt(db, body.question.strip())
    row = ai.start(db, user_id=p.user.id, username=p.user.username, purpose=ai.PURPOSE_QUESTION,
                   object_type=None, object_id=None, prompt=prompt, refs=refs)
    audit.record(db, "ai.request", actor_id=p.user.id, actor=p.user.username, ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None),
                 details={"ai_request_id": row.id, "purpose": row.purpose, "prompt_sha256": row.prompt_sha256,
                          "references": [r["label"] for r in refs]})
    db.commit()
    tasks.add_task(ai.run, row.id)
    return _out(row) | {"question": body.question.strip()}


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
    }


def _doc(d: KnowledgeDoc) -> dict:
    return {"id": d.id, "title": d.title, "body": d.body, "created_by": d.created_by, "created_at": d.created_at,
            "updated_at": d.updated_at}


@router.get("/ai/knowledge/docs")
def list_docs(p: Principal = Depends(require("ai.providers.manage")), db: Session = Depends(get_db)):
    return [_doc(d) for d in db.execute(select(KnowledgeDoc).order_by(KnowledgeDoc.title)).scalars()]


def _doc_audit(db: Session, request: Request, p: Principal, action: str, d: KnowledgeDoc) -> None:
    audit.record(db, action, actor_id=p.user.id, actor=p.user.username, object_type="knowledge_doc",
                 object_id=str(d.id), ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details={"title": d.title, "length": len(d.body)})


@router.post("/ai/knowledge/docs", status_code=201)
def add_doc(body: KnowledgeDocIn, request: Request, p: Principal = Depends(require("ai.providers.manage")),
            db: Session = Depends(get_db)):
    d = KnowledgeDoc(title=body.title.strip(), body=body.body.strip(), created_by=p.user.username)
    db.add(d)
    db.flush()
    _doc_audit(db, request, p, "knowledge.doc.create", d)
    db.commit()
    return _doc(d)


@router.put("/ai/knowledge/docs/{did}")
def update_doc(did: int, body: KnowledgeDocIn, request: Request,
               p: Principal = Depends(require("ai.providers.manage")), db: Session = Depends(get_db)):
    d = db.get(KnowledgeDoc, did)
    if d is None:
        raise Problem(404, "Runbook not found")
    d.title, d.body, d.updated_at = body.title.strip(), body.body.strip(), func.now()
    _doc_audit(db, request, p, "knowledge.doc.update", d)
    db.commit()
    db.refresh(d)
    return _doc(d)


@router.delete("/ai/knowledge/docs/{did}", status_code=204)
def delete_doc(did: int, request: Request, p: Principal = Depends(require("ai.providers.manage")),
               db: Session = Depends(get_db)):
    d = db.get(KnowledgeDoc, did)
    if d is None:
        raise Problem(404, "Runbook not found")
    _doc_audit(db, request, p, "knowledge.doc.delete", d)
    db.delete(d)
    db.commit()
