"""Knowledge search for the local AI (module 6, retrieval-augmented generation).

What the AI may look things up in, all of it already inside the deployment:
- closed incidents with their resolution and analyst notes ("we have seen this before"),
- CISA Known Exploited Vulnerabilities (fetched by cs-intel),
- runbooks and notes the team writes on the AI administration page.

Texts are embedded by the local embedding model through the AI Gateway (cs-ai-worker keeps the index current) and
compared by cosine similarity. Retrieved text is passed to the model as reference data, never as instructions,
and every request records which items it was given (core.ai_requests.refs).

Each indexed text belongs to the customer of the incident or runbook it comes from, and the database shows a
customer's session only its own texts and the shared ones (KEV, runbooks written for all customers). A search for
one customer's incident never returns another customer's history, also when a platform session runs it.
"""

import hashlib
import math
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from . import ai, incidents
from .db import scope_of
from .models import FeedItem, Incident, IncidentNote, KnowledgeChunk, KnowledgeDoc

SOURCES = ("incident", "kev", "runbook")
SOURCE_LABEL = {"incident": "Past incident", "kev": "Known exploited vulnerability", "runbook": "Runbook"}
CHUNK_CHARS = 1500
KEV_LIMIT = 1500
BATCH = 16
MIN_SCORE = 0.45


@dataclass
class Item:
    source: str
    ref: str
    chunk_no: int
    title: str
    text: str
    customer: int | None = None      # whose it is; None: shared by every customer

    @property
    def sha(self) -> str:
        return hashlib.sha256(f"{self.title}\n{self.text}".encode()).hexdigest()


@dataclass
class Hit:
    source: str
    ref: str
    title: str
    text: str
    score: float

    def label(self) -> str:
        return {"incident": f"incident #{self.ref}", "kev": self.ref, "runbook": f"runbook: {self.title}"}[self.source]

    def ref_dict(self) -> dict:
        return {"source": self.source, "ref": self.ref, "title": self.title, "label": self.label(),
                "score": round(self.score, 3)}


def chunk(text: str, size: int = CHUNK_CHARS) -> list[str]:
    """Split on paragraphs into chunks of about `size` characters; a very long paragraph is cut hard."""
    out, cur = [], ""
    for para in [p.strip() for p in text.replace("\r\n", "\n").split("\n\n") if p.strip()]:
        while len(para) > size:
            if cur:
                out.append(cur)
                cur = ""
            out.append(para[:size])
            para = para[size:]
        if cur and len(cur) + len(para) + 2 > size:
            out.append(cur)
            cur = para
        else:
            cur = f"{cur}\n\n{para}" if cur else para
    if cur:
        out.append(cur)
    return out


def _incident_text(db: Session, inc: Incident) -> str:
    notes = db.execute(select(IncidentNote.text).where(IncidentNote.incident_id == inc.id,
                                                       IncidentNote.kind == "note")
                       .order_by(IncidentNote.ts.desc()).limit(5)).scalars().all()
    parts = [f"{inc.title}. Severity {inc.severity}; opened by rule {inc.rule}; status {inc.status}.",
             inc.summary or ""]
    if inc.agent_name or inc.src_ip:
        parts.append(f"Asset: {inc.agent_name or inc.src_ip}.")
    if inc.mitre_ids:
        parts.append("ATT&CK: " + ", ".join(inc.mitre_ids) + ".")
    parts.append(f"Resolution: {inc.resolution}")
    parts += [f"Analyst note: {n}" for n in notes]
    return "\n".join(p for p in parts if p)[:3000]


def desired(db: Session) -> list[Item]:
    """What the index should hold, as this session sees it: everything for a platform session (the worker), one
    customer's own incidents and runbooks for a session that works for that customer."""
    scope = scope_of(db)
    items: list[Item] = []
    closed = db.execute(select(Incident).where(Incident.status.in_(incidents.CLOSED),
                                               Incident.resolution.is_not(None))
                        .order_by(Incident.closed_at.desc().nulls_last()).limit(2000)).scalars().all()
    items += [Item("incident", str(i.id), 0, f"Incident #{i.id}: {i.title}"[:300], _incident_text(db, i),
                   i.customer_id) for i in closed]
    if scope is None:
        kev = db.execute(select(FeedItem).where(FeedItem.source == "cisa_kev")
                         .order_by(FeedItem.published_at.desc()).limit(KEV_LIMIT)).scalars().all()
        items += [Item("kev", k.external_id, 0, k.title[:300], f"{k.title}\n{k.summary or ''}".strip())
                  for k in kev]
    docs = select(KnowledgeDoc).where(KnowledgeDoc.status == "approved")   # never drafts
    if scope is not None:
        docs = docs.where(KnowledgeDoc.customer_id == scope)
    for d in db.execute(docs).scalars():
        items += [Item("runbook", str(d.id), n, d.title[:300], c, d.customer_id)
                  for n, c in enumerate(chunk(d.body))]
    return items


def _normalise(v: list[float]) -> list[float]:
    n = math.sqrt(sum(x * x for x in v)) or 1.0
    return [x / n for x in v]


def refresh(db: Session, budget: int = 64) -> dict:
    """Bring the index up to date: drop chunks whose source is gone, embed up to `budget` new or changed ones."""
    model = ai.status().get("embed_model")
    if not model:
        return {"embedded": 0, "pending": 0, "removed": 0, "model": None}
    want = {(i.source, i.ref, i.chunk_no): i for i in desired(db)}
    indexed = select(KnowledgeChunk.id, KnowledgeChunk.source, KnowledgeChunk.ref, KnowledgeChunk.chunk_no,
                     KnowledgeChunk.content_sha, KnowledgeChunk.model)
    if scope_of(db) is not None:     # a customer's session also sees the shared texts: those are not its to remove
        indexed = indexed.where(KnowledgeChunk.customer_id == scope_of(db))
    have = {(c.source, c.ref, c.chunk_no): (c.id, c.content_sha, c.model) for c in db.execute(indexed).all()}
    stale = [v[0] for k, v in have.items() if k not in want]
    if stale:
        db.execute(delete(KnowledgeChunk).where(KnowledgeChunk.id.in_(stale)))
    todo = [i for k, i in want.items() if k not in have or have[k][1] != i.sha or have[k][2] != model]
    done = 0
    for start in range(0, min(len(todo), budget), BATCH):
        batch = todo[start:min(start + BATCH, budget)]
        used, vectors = ai.embed([f"{i.title}\n{i.text}" for i in batch])
        now = datetime.now(UTC)
        for i, v in zip(batch, vectors, strict=True):
            key = (i.source, i.ref, i.chunk_no)
            row = db.get(KnowledgeChunk, have[key][0]) if key in have else None
            if row is None:
                row = KnowledgeChunk(source=i.source, ref=i.ref, chunk_no=i.chunk_no, customer_id=i.customer)
                db.add(row)
            row.title, row.text, row.content_sha, row.model = i.title, i.text, i.sha, used
            row.embedding, row.updated_at = _normalise([float(x) for x in v]), now
        db.commit()
        done += len(batch)
    db.commit()
    _cache.clear()
    return {"embedded": done, "pending": len(todo) - done, "removed": len(stale), "model": model}


_cache: dict = {}


def _vectors(db: Session, model: str) -> list[tuple]:
    """The indexed texts this session may see, kept in memory per customer scope until the index changes."""
    scope = scope_of(db)
    stamp = db.execute(select(func.count(), func.max(KnowledgeChunk.updated_at))
                       .where(KnowledgeChunk.model == model)).one()
    kept = _cache.get(scope)
    if kept is None or kept["key"] != (model, *stamp):
        rows = db.execute(select(KnowledgeChunk.source, KnowledgeChunk.ref, KnowledgeChunk.title,
                                 KnowledgeChunk.text, KnowledgeChunk.embedding, KnowledgeChunk.customer_id)
                          .where(KnowledgeChunk.model == model)).all()
        kept = _cache[scope] = {"key": (model, *stamp), "rows": rows}
    return kept["rows"]


def search(db: Session, query: str, k: int = 5, sources: tuple[str, ...] = SOURCES,
           exclude: tuple[str, str] | None = None, min_score: float = MIN_SCORE,
           customer: int | None = None) -> list[Hit]:
    """Most similar items, best chunk per document. Empty if no embedding model or nothing relevant.

    customer: search for this customer only (its own texts and the shared ones), whatever the session may see.
    A search about one customer's incident always names it, so that a platform session cannot bring another
    customer's history into the answer."""
    try:
        model, vecs = ai.embed([query[:4000]], timeout=20)
    except ai.AiUnavailable:
        return []
    q = _normalise([float(x) for x in vecs[0]])
    best: dict[tuple[str, str], Hit] = {}
    for source, ref, title, text, emb, owner in _vectors(db, model):
        if source not in sources or (exclude and (source, ref) == exclude) or len(emb) != len(q):
            continue
        if customer is not None and owner is not None and owner != customer:
            continue
        score = sum(a * b for a, b in zip(q, emb, strict=True))
        if score >= min_score and ((source, ref) not in best or best[(source, ref)].score < score):
            best[(source, ref)] = Hit(source, ref, title, text, score)
    return sorted(best.values(), key=lambda h: h.score, reverse=True)[:k]


def stats(db: Session) -> dict:
    rows = db.execute(select(KnowledgeChunk.source, func.count(func.distinct(KnowledgeChunk.ref)),
                             func.count(), func.max(KnowledgeChunk.updated_at))
                      .group_by(KnowledgeChunk.source)).all()
    by = {s: {"documents": d, "chunks": c, "updated": u} for s, d, c, u in rows}
    return {s: by.get(s, {"documents": 0, "chunks": 0, "updated": None}) | {"label": SOURCE_LABEL[s]}
            for s in SOURCES}
