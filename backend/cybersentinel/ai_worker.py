"""Automatic incident summaries (module 5), run as its own container (cs-ai-worker).

Every 30 seconds it picks at most one open incident that needs a summary and asks the local model, one request at a
time (CPU inference takes 30-60 s and Ollama answers one request at a time anyway). It never touches incident
creation or alert ingestion: those run in other containers and never wait for it. When AI is off or unreachable it
does nothing and tries again on the next round. Every request is in the AI audit trail as username "system",
trigger "auto".

Which incident:
- open, active in the last 3 days, highest severity first, then most recent;
- never summarised, or grown to at least twice the alerts (and 10 more) since the last summary;
- at least 1 hour since its last summary (cooldown), at most 6 automatic summaries per incident per day;
- after a failed automatic attempt, wait 15 minutes before trying that incident again.

Customers: the model answers one request at a time for the whole platform, so the worker looks across all customers
for the incident that needs it most. Everything after that choice (building the prompt, the knowledge search, the
stored request, notes and audit records) is done as the incident's customer, so one customer's data never reaches
another customer's prompt or answer. Briefings, report summaries, noise proposals and runbook drafts are written
for one customer at a time, starting with a different customer each round.

Run: python -m cybersentinel.ai_worker  (--once: one round; --health: container health check)
"""

import logging
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

from sqlalchemy import case, func, select, text
from sqlalchemy.orm import Session

from . import ai, ai_risk, audit, incidents
from .config import get_settings
from .db import _sessionmaker, customer_scope, set_scope
from .models import AiRequest, Customer, Incident

log = logging.getLogger("cybersentinel.ai_worker")

INTERVAL = 30
ACTIVE_WINDOW = timedelta(days=3)
COOLDOWN = timedelta(hours=1)
ERROR_RETRY = timedelta(minutes=15)
MAX_AUTO_PER_DAY = 6
GROWTH_FACTOR, GROWTH_MIN = 2, 10
HEARTBEAT = Path("/tmp/ai-worker.heartbeat")  # noqa: S108 (container tmpfs)
_LOCK = 0x43_53_41_49  # "CSAI": one worker at a time, even if two containers run


def _needs_summary(inc: Incident, history: list[AiRequest], now: datetime) -> bool:
    if any(r.status == "running" for r in history):
        return False
    last = history[0] if history else None
    if last is None:
        return True
    if last.trigger == "auto" and last.status == "error" and now - last.created_at < ERROR_RETRY:
        return False
    auto_today = sum(1 for r in history if r.trigger == "auto" and now - r.created_at < timedelta(days=1))
    if auto_today >= MAX_AUTO_PER_DAY:
        return False
    ok = next((r for r in history if r.status == "ok"), None)
    if ok is None:  # every attempt failed so far
        return last.status == "error"
    if now - ok.created_at < COOLDOWN:
        return False
    before = ok.alert_count or 0
    return inc.alert_count >= max(before * GROWTH_FACTOR, before + GROWTH_MIN)


def pick(db: Session, now: datetime | None = None) -> Incident | None:
    now = now or datetime.now(UTC)
    rank = case(incidents.SEVERITY_RANK, value=Incident.severity, else_=0)
    rows = db.execute(select(Incident).where(Incident.status.in_(incidents.OPEN),
                                             Incident.last_seen >= now - ACTIVE_WINDOW)
                      .order_by(rank.desc(), Incident.last_seen.desc()).limit(200)).scalars().all()
    for inc in rows:
        history = db.execute(select(AiRequest).where(
            AiRequest.object_type == "incident", AiRequest.object_id == str(inc.id),
            AiRequest.purpose == ai.PURPOSE_INCIDENT_SUMMARY).order_by(AiRequest.id.desc()).limit(20)).scalars().all()
        if _needs_summary(inc, history, now):
            return inc
    return None


def run_once() -> str:
    """One round: score or summarise at most one incident. Returns what happened, for logs and tests.

    The AI risk score comes first (it is part of alerting); summaries only run when no incident waits for a score."""
    s = get_settings()
    if not s.ai_enabled:
        return "off"
    db = _sessionmaker()()
    try:
        if ai.fail_stale(db, s.ai_timeout_seconds + 120):
            db.commit()
        # transaction-level lock: released by the commit below, so it can never be left behind
        if not db.execute(text("SELECT pg_try_advisory_xact_lock(:k)"), {"k": _LOCK}).scalar_one():
            return "busy"
        if db.execute(select(func.count()).select_from(AiRequest).where(
                AiRequest.status == "running", AiRequest.provider == "local")).scalar_one():
            return "busy"   # an analyst's request is running: the model answers one at a time
        scoring = ai_risk.pick(db)
        inc = scoring or (pick(db) if s.ai_auto_summary else None)
        if inc is None:
            return "idle"
        if not ai.status()["available"]:
            return "unavailable"
        cid = inc.customer_id
        set_scope(db, cid)   # from here on as the incident's customer: its prompt is built from its own data only
        if scoring is not None:
            row = ai_risk.start(db, inc)
        else:
            prompt, refs = ai.incident_prompt(db, inc)
            row = ai.start(db, user_id=None, username="system", purpose=ai.PURPOSE_INCIDENT_SUMMARY,
                           object_type="incident", object_id=str(inc.id), prompt=prompt, refs=refs,
                           trigger="auto", alert_count=inc.alert_count, customer=cid)
            audit.record(db, "ai.request", actor="system", object_type="incident", object_id=str(inc.id),
                         details={"ai_request_id": row.id, "purpose": row.purpose, "trigger": "auto",
                                  "prompt_sha256": row.prompt_sha256, "prompt_chars": len(row.prompt),
                                  "alert_count": inc.alert_count})
        db.commit()
        rid, iid = row.id, inc.id
    finally:
        db.close()   # rolls back (and releases the lock) on every early return
    with customer_scope(cid):
        if scoring is not None:
            return ai_risk.finish(_sessionmaker(), rid, iid)
        ai.run(rid)
    return f"summarised incident {iid}"


_turn = 0


def _customers() -> list[int]:
    """The active customers, starting with a different one each time, so that none waits behind another."""
    global _turn
    with _sessionmaker()() as db:
        ids = list(db.execute(select(Customer.id).where(Customer.active.is_(True)).order_by(Customer.id)).scalars())
    if not ids:
        return []
    _turn += 1
    k = _turn % len(ids)
    return ids[k:] + ids[:k]


def _model_busy() -> bool:
    """A request of any customer is running: the model answers one at a time. Asked as the platform."""
    with _sessionmaker()() as db:
        return bool(db.execute(select(func.count()).select_from(AiRequest)
                               .where(AiRequest.status == "running", AiRequest.provider == "local")).scalar_one())


_next_refresh = 0.0
REFRESH_EVERY = 300


def knowledge_round(force: bool = False) -> dict | None:
    """Keep the knowledge index current (module 6). Runs only when no summary is waiting. One pass as the platform
    covers every customer: each indexed text is stored as its incident's or runbook's customer's."""
    global _next_refresh
    s = get_settings()
    if not s.ai_enabled or (not force and time.monotonic() < _next_refresh):
        return None
    from . import knowledge
    db = _sessionmaker()()
    try:
        r = knowledge.refresh(db, budget=64)
    except ai.AiUnavailable as e:
        log.info("knowledge index not updated: %s", e)
        r = None
    finally:
        db.close()
    _next_refresh = time.monotonic() + (0 if r and r["pending"] else REFRESH_EVERY)
    if r and (r["embedded"] or r["removed"]):
        log.info("knowledge index: %s", r)
    return r


_next_draft = 0.0
DRAFT_EVERY = 600


def draft_round(force: bool = False) -> int | None:
    """Draft one runbook for an incident pattern with enough resolved cases (module 6). Only when idle. The cases
    of one draft are one customer's, and the draft is that customer's."""
    global _next_draft
    if not get_settings().ai_enabled or (not force and time.monotonic() < _next_draft):
        return None
    busy = _model_busy()
    waiting = False
    for cid in _customers():
        with customer_scope(cid):
            found, started, doc = _draft_one(busy)
        waiting = waiting or found
        if started:
            _next_draft = time.monotonic() + DRAFT_EVERY
            return doc
    _next_draft = time.monotonic() + (DRAFT_EVERY if waiting else 3 * DRAFT_EVERY)
    return None


def _draft_one(busy: bool) -> tuple[bool, bool, int | None]:
    """For the customer in scope: (a pattern is waiting, a draft was started, the draft's id)."""
    from . import runbooks
    db = _sessionmaker()()
    try:
        cands = runbooks.candidates(db)
        if not cands:
            return False, False, None
        if busy or not ai.status()["available"]:
            return True, False, None
        pattern, incs = cands[0]
        title = runbooks.title_for(incs)
        row = runbooks.start_draft(db, incs, title=title, pattern=pattern, username="system", trigger="auto")
        db.commit()
        rid = row.id
    finally:
        db.close()
    doc = runbooks.finish_draft(rid, title, pattern)
    log.info("runbook draft for %s: %s", pattern, f"draft #{doc}" if doc else "failed")
    return True, True, doc

_next_digest = 0.0
DIGEST_EVERY = 300


def digest_round(force: bool = False, jobs=None) -> str | None:
    """Scheduled AI work when idle (ai_digest.py): the daily briefing, report summaries, noise-tuning proposals.
    At most one request per round, in that order of importance, for the first customer that has one due."""
    global _next_digest
    s = get_settings()
    if not s.ai_enabled or not s.ai_auto_digest or (not force and time.monotonic() < _next_digest):
        return None
    _next_digest = time.monotonic() + DIGEST_EVERY
    if _model_busy() or not ai.status()["available"]:
        return None
    for cid in _customers():
        with customer_scope(cid):
            done = _digest_one(jobs)
        if done is not None:
            _next_digest = 0.0   # more may be due: look again next idle round
            return done
    return None


def _digest_one(jobs) -> str | None:
    """For the customer in scope: start, run and finish the first job that is due."""
    from . import ai_digest
    db = _sessionmaker()()
    try:
        now = datetime.now(UTC)
        started = None
        for job in jobs or ai_digest.JOBS:
            started = job(db, now)
            if started is not None:
                break
        if started is None:
            return None
        row, extra = started
        db.commit()
        rid = row.id
    finally:
        db.close()
    ai.run(rid)
    return ai_digest.finish(_sessionmaker(), rid, extra)



def review_round() -> str | None:
    """Claude reviews (review.py) of Alert and Fast path incidents, for the clients that switched it on: at most
    one per round, starting with a different customer each time. It does not use the local model, so it does not
    wait for it. Also answers the Test button of the Claude API card."""
    if not get_settings().ai_enabled:
        return None
    from . import review
    with _sessionmaker()() as db:
        tested = review.answer_test(db)
    for cid in _customers():
        with customer_scope(cid):
            done = review.run_once(_sessionmaker())
        if done:
            return done
    return tested


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        try:
            return 0 if time.time() - HEARTBEAT.stat().st_mtime < 900 else 1
        except OSError:
            return 1
    if "--once" in argv:
        print(run_once())
        print(knowledge_round(force=True))
        return 0
    log.info("automatic incident summaries: every %s s, one at a time", INTERVAL)
    while True:
        HEARTBEAT.touch()
        try:
            result = run_once()
            if result.startswith(("summarised", "scored")):
                log.info(result)
            elif result == "idle":
                knowledge_round()
                draft_round()
                done = digest_round()
                if done:
                    log.info("scheduled AI work: %s", done)
        except Exception:  # keep running; the next round retries
            log.exception("AI worker round failed")
        HEARTBEAT.touch()
        try:
            reviewed = review_round()
            if reviewed:
                log.info(reviewed)
        except Exception:  # a failed review never stops the summaries
            log.exception("review round failed")
        HEARTBEAT.touch()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
