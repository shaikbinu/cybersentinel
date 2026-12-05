"""AI assistance (module 5): local-model incident summaries through the AI Gateway, and the AI audit trail."""

from fastapi import APIRouter, BackgroundTasks, Depends, Query, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import ai, audit
from ..config import get_settings
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import AiRequest, Incident

router = APIRouter(tags=["ai"])

MAX_RUNNING = 3   # CPU inference: Ollama answers one request at a time; more would only queue


def _out(r: AiRequest, full: bool = False) -> dict:
    d = {"id": r.id, "created_at": r.created_at, "finished_at": r.finished_at, "username": r.username,
         "purpose": r.purpose, "object_type": r.object_type, "object_id": r.object_id, "status": r.status,
         "model": r.model, "response": r.response, "error": r.error, "prompt_tokens": r.prompt_tokens,
         "completion_tokens": r.completion_tokens, "duration_ms": r.duration_ms, "trigger": r.trigger}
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
    row = ai.start(db, user_id=p.user.id, username=p.user.username, purpose=ai.PURPOSE_INCIDENT_SUMMARY,
                   object_type="incident", object_id=str(iid), prompt=ai.incident_prompt(db, inc),
                   alert_count=inc.alert_count)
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
