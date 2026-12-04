"""Threat Intelligence page: vulnerability feeds, known-bad indicators and the alerts that matched them."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import intel
from ..db import get_db
from ..deps import Principal, require
from ..models import FeedItem, FeedStatus, Indicator

router = APIRouter(prefix="/intel", tags=["intel"])


@router.get("/summary")
def summary(days: int = Query(7, ge=1, le=30), p: Principal = Depends(require("incidents.read")),
            db: Session = Depends(get_db)):
    now = datetime.now(UTC)
    feeds = [{"source": f.source, "last_success": f.last_success, "last_error": f.last_error, "items": f.items_total}
             for f in db.execute(select(FeedStatus).order_by(FeedStatus.source)).scalars()]
    kev = db.execute(select(FeedItem).where(FeedItem.source == "cisa_kev")
                     .order_by(FeedItem.published_at.desc()).limit(25)).scalars()
    nvd = db.execute(select(FeedItem).where(FeedItem.source == "nvd", FeedItem.severity == "critical")
                     .order_by(FeedItem.published_at.desc()).limit(25)).scalars()

    def item(f: FeedItem) -> dict:
        return {"id": f.external_id, "title": f.title, "summary": f.summary, "severity": f.severity,
                "published_at": f.published_at, "url": f.url}

    return {"days": days, "feeds": feeds, "indicators": intel.counts(db),
            "matches": intel.matched_alerts(db, now - timedelta(days=days)),
            "kev": [item(f) for f in kev], "nvd_critical": [item(f) for f in nvd]}


@router.get("/indicators")
def search_indicators(q: str = Query(..., min_length=3, max_length=200),
                      p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """Look up an address (exact, or inside a listed network) or search indicator values."""
    q = q.strip()
    m = intel.Matcher.load(db).match(q)
    rows = db.execute(select(Indicator).where(or_(Indicator.value == q, Indicator.value.startswith(q)))
                      .order_by(Indicator.value).limit(50)).scalars().all()
    if m and all(r.id != m.id for r in rows):
        rows.insert(0, m)
    return [{"value": r.value, "kind": r.kind, "source": intel.SOURCE_NAMES.get(r.source, r.source),
             "description": r.description, "severity": r.severity, "last_seen": r.last_seen} for r in rows]
