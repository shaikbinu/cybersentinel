"""Threat Intelligence page: vulnerability feeds, known-bad indicators and the alerts that matched them."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from .. import audit, intel, lookups
from .. import integrations as ig
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import FeedItem, FeedStatus, Incident, Indicator
from ..schemas import LookupIn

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

    names = intel.source_names(db)
    adv = db.execute(select(FeedItem).where(FeedItem.source.not_in(("cisa_kev", "nvd")))
                     .order_by(FeedItem.published_at.desc()).limit(25)).scalars()
    return {"days": days, "feeds": feeds, "indicators": intel.counts(db),
            "advisories": [{**item(f), "source": names.get(f.source, f.source)} for f in adv],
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
    names = intel.source_names(db)
    return [{"value": r.value, "kind": r.kind, "source": names.get(r.source, r.source),
             "description": r.description, "severity": r.severity, "last_seen": r.last_seen} for r in rows]


def _labels(db: Session) -> dict[str, str]:
    return {r.name: r.label or ig.BY_NAME[r.template].label for r in ig.added(db) if r.template in ig.BY_NAME}


def _services(db: Session) -> list[dict]:
    return [{"name": n, "label": _labels(db).get(n, n), "kinds": list(k.lookup_kinds)}
            for n, k in {n: k for kind in lookups.KINDS for n, k in lookups.providers(db, kind)}.items()]


def _results(db: Session, kind: str, value: str) -> list[dict]:
    labels = _labels(db)
    return [lookups.out(r, labels.get(r.provider)) for r in lookups.latest(db, kind, value)]


@router.get("/lookups")
def get_lookups(value: str = Query(..., min_length=3, max_length=253),
                p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    try:
        kind, value = lookups.classify(value)
    except lookups.NotAllowed as e:
        raise Problem(400, str(e)) from None
    return {"kind": kind, "value": value, "results": _results(db, kind, value), "services": _services(db)}


@router.post("/lookups", status_code=202)
def look_up(body: LookupIn, request: Request, p: Principal = Depends(require("incidents.write")),
            db: Session = Depends(get_db)):
    """Ask the switched-on services about one indicator. Only the indicator value is sent to them."""
    if body.incident_id is not None and db.get(Incident, body.incident_id) is None:
        raise Problem(404, "Incident not found")
    try:
        _, new = lookups.request(db, body.value, p.user.username, incident_id=body.incident_id)
        kind, value = lookups.classify(body.value)
    except lookups.NotAllowed as e:
        raise Problem(400, str(e)) from None
    if not lookups.providers(db, kind):
        raise Problem(409, "No lookup service is set up for this kind of indicator (Integrations page)")
    if new:
        audit.record(db, "intel.lookup", actor_id=p.user.id, actor=p.user.username, object_type="indicator",
                     object_id=value, ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                     details={"kind": kind, "services": sorted(r.provider for r in new),
                              "incident": body.incident_id, "trigger": "user"})
    db.commit()
    return {"kind": kind, "value": value, "results": _results(db, kind, value), "services": _services(db)}


@router.get("/lookups/incident/{iid}")
def incident_indicators(iid: int, p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """Public indicators found in an incident's alerts, with the latest lookup results for each."""
    if db.get(Incident, iid) is None:
        raise Problem(404, "Incident not found")
    labels = _labels(db)
    return {"services": _services(db),
            "indicators": [{"kind": k, "value": v, "results": _results(db, k, v),
                            "reputation": lookups.reputation(lookups.latest(db, k, v), labels)}
                           for k, v in lookups.observables(db, iid)]}
