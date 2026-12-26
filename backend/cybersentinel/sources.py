"""Integrations added on the Integrations page (VirusTotal, OTX, AbuseIPDB, abuse.ch, indicator feeds by URL):
scheduled indicator imports, connection tests and indicator lookups. Runs inside the cs-intel worker.

Nothing runs before the integration's internet destinations are approved on the server (deploy step 35); the egress
proxy would refuse them anyway. Credentials are read from OpenBao (kv/connectors/<name>, or a customer's own
kv/customers/<id>/connectors/<name>) with the worker's own read-only AppRole and kept in memory only.

Reputation lookups and feeds are shared by all customers and handled once. A customer's own sources (breach
checks, email DNS, attack surface, cloud accounts, Teams channels) are handled in a round that works for that
customer: its settings, its credentials, and results stored as its data.
"""

import ipaddress
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from . import audit, exposure, intel, lookups, providers
from . import integrations as ig
from .feeds import _status, clean
from .models import Incident, Lookup

log = logging.getLogger("cybersentinel.sources")
_creds_cache: dict[str, tuple[object, dict]] = {}
SEVERITIES = ("critical", "high", "medium")
URL_FEEDS = ("feed", "advisory_feed")   # always import (no separate "feed" switch)
CLOUDS = ("azure", "oci", "aws", "gcp")
ALWAYS = (*URL_FEEDS, *exposure.KINDS, "hudsonrock", "email_dns", "attack_surface", *CLOUDS)


def creds(db: Session, name: str) -> dict:
    """Credentials of one integration from OpenBao (re-read after they change on the page). Each customer's own
    integrations have their own place there, so two customers' integrations of the same name never share a key."""
    from .vault import VaultError, read_kv
    r = ig.row(db, name)
    path = ig.vault_path(db, name)
    version = r.secret_updated_at
    hit = _creds_cache.get(path)
    if hit and hit[0] == version:
        return hit[1]
    if not r.secret_fields:
        c: dict = {}
    else:
        try:
            c = read_kv(path)
        except VaultError as e:
            raise providers.ServiceError(f"credentials not readable from OpenBao: {e}") from None
    _creds_cache[path] = (version, c)
    return c


def mine(db: Session, shared: bool | None = None) -> list:
    """The added integrations one round of the worker handles. shared=True: the services every customer shares
    (the platform's round). shared=False: one customer's own sources (a round that works for that customer; it
    can see the shared ones too, and leaves them alone). None: all of them."""
    rows = ig.added(db)
    return rows if shared is None else [r for r in rows if (r.template in ig.SHARED) == shared]


def indicator(kind: str, value: str) -> tuple[str, str] | None:
    """A feed entry as (kind, value), or None when it is not a valid public indicator."""
    value = (value or "").strip().lower()
    if kind in ("cidr", "auto") and "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            return None
        if intel._internal(net) or net.prefixlen < 8:
            return None
        return ("ip", str(net.network_address)) if net.num_addresses == 1 else ("cidr", str(net))
    try:
        got = lookups.classify(value)
    except lookups.NotAllowed:
        return None
    return got if kind in ("auto", got[0]) else None


def _items(name: str, entries: list[tuple[str, str, str]], severity: str, label: str) -> list[dict]:
    out, seen = [], set()
    for kind, value, desc in entries:
        got = indicator(kind, value)
        if got is None or got in seen:
            continue
        seen.add(got)
        out.append({"source": name, "kind": got[0], "value": got[1][:500], "severity": severity,
                    "description": clean(desc or f"Listed by {label}", 300)})
        if len(out) >= 200000:
            break
    return out


def _dw_test(name: str):
    from . import attacksurface, cloud, darkweb, emailsec
    if name in CLOUDS:
        return cloud.test(name)
    return {"hudsonrock": darkweb.hr_test, "email_dns": emailsec.test, "attack_surface": attacksurface.test}.get(name)


def fetch(db: Session, name: str) -> str:
    """Import the indicators of one added integration now. Returns a short result line."""
    r = ig.row(db, name)
    k = ig.BY_NAME[r.template or ""]
    st = ig.settings(db, name)
    ok, why = ig.egress_ready(db, name)
    if not ok:
        raise providers.ServiceError(why)
    c = creds(db, name)
    label = r.label or k.label
    if k.name in exposure.KINDS:
        return exposure.run(db, name, k.name, c, st)
    if k.name == "hudsonrock":
        from . import darkweb
        doms = exposure.domains(st)
        if not doms:
            raise providers.ServiceError("no email domain set")
        return darkweb.run_hr(db, name, st, doms)
    if k.name == "email_dns":
        from . import emailsec
        return emailsec.run(db, name, st)
    if k.name == "attack_surface":
        from . import attacksurface
        return attacksurface.run(db, name, st)
    if k.name in CLOUDS:
        from . import cloud
        return cloud.run(db, name, k.name, c, st)
    if k.name == "advisory_feed":
        from .feeds import store
        severity = st.get("severity") if st.get("severity") in (*SEVERITIES, "info") else "info"
        n = store(db, name, providers.parse_advisories(providers.feed_fetch(c, st), name, severity))
        db.commit()
        return f"{n} advisories"
    if k.name == "feed":
        text = providers.feed_fetch(c, st).decode("utf-8", "replace")
        severity = st.get("severity") if st.get("severity") in SEVERITIES else "high"
        items = _items(name, providers.parse_list(text, st), severity, label)
    else:
        # Always the last 30 days, not "since the last run": every import re-confirms what is still current, so
        # indicators are only dropped when a service stops listing them for 7 days (intel.STALE), never because an
        # hourly run found nothing new.
        since = datetime.now(UTC) - timedelta(days=30)
        items = _items(name, providers.FEED[k.name](c, st, since.strftime("%Y-%m-%dT%H:%M:%S")), "high", label)
    if not items:
        # Nothing new is not a failure: keep everything already imported, record the check as successful.
        _status(db, name, success=True, count=_held(db, name))
        db.commit()
        return f"no new indicators; {_held(db, name)} kept"
    intel.store(db, name, items)
    n = _held(db, name)
    _status(db, name, success=True, count=n)
    db.commit()
    return f"{n} indicators"


def _held(db: Session, name: str) -> int:
    from sqlalchemy import func

    from .models import Indicator
    return db.execute(select(func.count()).select_from(Indicator).where(Indicator.source == name)).scalar_one()


def interval(db: Session, name: str) -> int:
    return max(15, int(ig.settings(db, name).get("interval_minutes") or 60)) * 60


def feeds_due(db: Session, last_run: dict[str, float], now: float, shared: bool | None = None) -> list[str]:
    out = []
    for r in mine(db, shared):
        k = ig.BY_NAME.get(r.template or "")
        st = ig.settings(db, r.name)
        if not k or not k.feed or not r.enabled or (k.name not in ALWAYS and not st.get("feed")):
            continue
        if now - last_run.get(r.name, -1e12) >= interval(db, r.name):
            out.append(r.name)
    return out


def run_feed(db: Session, name: str) -> bool:
    try:
        log.info("integration %s: %s", name, fetch(db, name))
        return True
    except Exception as exc:  # noqa: BLE001 (one failing source must not stop the others)
        db.rollback()
        _status(db, name, success=False, error=f"{type(exc).__name__}: {exc}")
        db.commit()
        log.warning("integration %s failed: %s", name, exc)
        return False


def answer_tests(db: Session, shared: bool | None = None) -> None:
    for r in mine(db, shared):
        if ig.take_test(db, r.name) is None:
            continue
        k = ig.BY_NAME.get(r.template or "")
        try:
            ok, why = ig.egress_ready(db, r.name)
            if not ok:
                raise providers.ServiceError(why)
            from . import notify
            test = (providers.TEST.get(k.name) or exposure.TEST.get(k.name) or _dw_test(k.name)
                    or notify.TEST.get(k.name)) if k else None
            msg = test(creds(db, r.name), ig.settings(db, r.name)) if test else "unknown template"
            if k and k.feed and (k.name in ALWAYS or ig.settings(db, r.name).get("feed")) and r.enabled:
                msg += f"; import: {fetch(db, r.name)}"
            ig.report_test(db, r, True, msg)
        except Exception as exc:  # noqa: BLE001
            db.rollback()
            ig.report_test(db, r, False, f"{exc}" if isinstance(exc, providers.ServiceError)
                           else f"{type(exc).__name__}: {exc}")


def process_lookups(db: Session, limit: int = 20) -> int:
    """Perform waiting lookups, each within its service's per-minute and per-day limits."""
    now = datetime.now(UTC)
    pending = db.execute(select(Lookup).where(Lookup.status == "pending").order_by(Lookup.requested_at)
                         .limit(200)).scalars().all()
    done = 0
    finished: set[tuple[str, str]] = set()
    for r in pending:
        if done >= limit:
            break
        k = ig.kind_of(db, r.provider)
        row = ig.Integration.find(db, r.provider)
        st = ig.settings(db, r.provider)
        fail = None
        if k is None or row is None or not row.enabled or k.name not in providers.LOOKUP:
            fail = "This service is switched off or was removed"
        else:
            ok, why = ig.egress_ready(db, r.provider)
            if not ok:
                fail = why
        if fail is None:
            if lookups.used(db, r.provider, now - timedelta(minutes=1)) >= int(st.get("per_minute") or 4):
                continue                                   # stays waiting until the next minute
            if lookups.used(db, r.provider, now - timedelta(days=1)) >= int(st.get("per_day") or 500):
                r.status, r.done_at = "limited", datetime.now(UTC)
                r.summary = f"Daily limit of {st.get('per_day')} lookups reached; try again later"
                db.commit()
                continue
            try:
                res = providers.LOOKUP[k.name](creds(db, r.provider), r.kind, r.value)
                r.status, r.verdict = "ok", res.get("verdict") or "unknown"
                r.summary, r.link = clean(res.get("summary"), 300), (res.get("link") or None)
                r.details = res.get("details") or {}
            except Exception as exc:  # noqa: BLE001
                r.status, r.summary = "error", clean(str(exc) if isinstance(exc, providers.ServiceError)
                                                     else f"{type(exc).__name__}: {exc}", 300)
            r.done_at = datetime.now(UTC)
            done += 1
        else:
            r.status, r.summary, r.done_at = "error", clean(fail, 300), datetime.now(UTC)
        db.commit()
        finished.add((r.kind, r.value))
    for kind, value in finished:
        lookups.apply_reputation(db, kind, value, labels())
    return done


def labels() -> dict[str, str]:
    from .db import _sessionmaker
    with _sessionmaker()() as db:
        return {r.name: r.label or ig.BY_NAME[r.template].label for r in ig.added(db) if r.template in ig.BY_NAME}


def auto_lookups(db: Session, limit: int = 10) -> int:
    """Queue automatic lookups: the public source address of incidents opened in the last day (services set to look
    up new incidents), then every public indicator of open high and critical incidents (services set to look up those).
    Returns how many lookups were queued."""
    since = datetime.now(UTC) - timedelta(days=1)
    queued = 0
    if lookups.providers(db, "ip", auto=True):
        for inc in db.execute(select(Incident).where(Incident.created_at >= since, Incident.src_ip.is_not(None))
                              .order_by(Incident.created_at.desc()).limit(50)).scalars():
            try:
                kind, value = lookups.classify(inc.src_ip or "")
            except lookups.NotAllowed:
                continue
            queued += _auto_request(db, inc.id, kind, value, "auto")
            db.commit()
            if queued >= limit:
                return queued
    return queued + _auto_high(db, since, limit - queued)


PER_INCIDENT = 8          # indicators of one incident looked up automatically, at most
ACTIVE = timedelta(days=3)


def _auto_high(db: Session, since: datetime, limit: int) -> int:
    from . import incidents
    if limit <= 0 or not any(lookups.providers(db, k, auto=True, high=True) for k in lookups.KINDS):
        return 0
    queued = 0
    risk = func.coalesce(func.greatest(Incident.verdict_score, Incident.ai_score), -1)
    # open incidents that are high or critical, or still need action (not handled automatically): highest risk first
    for inc in db.execute(select(Incident).where(
            Incident.status.in_(incidents.OPEN), Incident.last_seen >= datetime.now(UTC) - ACTIVE,
            or_(Incident.severity.in_(("critical", "high")), Incident.handled_auto.is_(False)))
            .order_by(risk.desc(), Incident.last_seen.desc()).limit(50)).scalars().all():
        for kind, value in lookups.observables(db, inc.id)[:PER_INCIDENT]:
            queued += _auto_request(db, inc.id, kind, value, "auto_high")
        db.commit()
        if queued >= limit:
            break
    return queued


def _auto_request(db: Session, incident_id: int, kind: str, value: str, trigger: str) -> int:
    _, new = lookups.request(db, value, "system", incident_id=incident_id, auto=True, high=trigger == "auto_high")
    if new:
        audit.record(db, "intel.lookup", actor="system", object_type="indicator", object_id=value,
                     details={"kind": kind, "services": sorted(r.provider for r in new), "incident": incident_id,
                              "trigger": trigger})
    return len(new)
