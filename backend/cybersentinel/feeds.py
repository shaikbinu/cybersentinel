"""Threat-intelligence feed worker (container cs-intel).

Fetches public feeds through the Squid egress proxy, which only lets this worker reach the hosts in
deploy/config/squid/intel-feeds.txt:

- CISA Known Exploited Vulnerabilities (KEV) catalogue
- NIST NVD API 2.0: CVEs published in the last few days with CVSS v3 severity CRITICAL or HIGH

Feed content is untrusted: only a few fields are kept, control characters are removed, every string
is length-limited, and nothing from a feed is ever interpreted as an instruction or markup.

Run:  python -m cybersentinel.feeds          (loop, every CS_FEED_INTERVAL_MINUTES)
      python -m cybersentinel.feeds --once   (single pass, used by checks)
"""

import json
import logging
import re
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .config import get_settings
from .models import FeedItem, FeedStatus

log = logging.getLogger("cybersentinel.feeds")

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
MAX_BYTES = 25 * 1024 * 1024
USER_AGENT = "CyberSentinel-feed/1.0"
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f​-‏‪-‮⁦-⁩]")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def clean(value: Any, limit: int) -> str:
    text = _CTRL.sub(" ", str(value or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text[: limit - 1] + "…" if len(text) > limit else text


def _date(value: str) -> datetime:
    value = value.strip()
    if len(value) == 10:
        return datetime.strptime(value, "%Y-%m-%d").replace(tzinfo=UTC)
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def parse_kev(doc: dict, limit: int = 200) -> list[dict]:
    items = []
    for v in doc.get("vulnerabilities", []):
        cve = clean(v.get("cveID"), 32)
        if not _CVE.match(cve):
            continue
        try:
            added = _date(str(v.get("dateAdded", "")))
        except ValueError:
            continue
        product = clean(f"{v.get('vendorProject', '')} {v.get('product', '')}", 120)
        name = clean(v.get("vulnerabilityName"), 200)
        ransomware = str(v.get("knownRansomwareCampaignUse", "")).lower() == "known"
        items.append({
            "source": "cisa_kev",
            "external_id": cve,
            "title": clean(f"{cve} · {name or product}", 300),
            "summary": clean(f"{product}. {v.get('shortDescription', '')}"
                             + (" Used in ransomware campaigns." if ransomware else ""), 1000),
            "severity": "critical",
            "exploited": True,
            "published_at": added,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
        })
    items.sort(key=lambda i: i["published_at"], reverse=True)
    return items[:limit]


def parse_nvd(doc: dict) -> list[dict]:
    items = []
    for entry in doc.get("vulnerabilities", []):
        c = entry.get("cve", {})
        cve = clean(c.get("id"), 32)
        if not _CVE.match(cve) or c.get("vulnStatus") == "Rejected":
            continue
        try:
            published = _date(str(c.get("published", "")))
        except ValueError:
            continue
        severity, score = None, None
        metrics = c.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30"):
            for m in metrics.get(key, []):
                data = m.get("cvssData", {})
                if m.get("type") == "Primary" or severity is None:
                    severity, score = str(data.get("baseSeverity", "")).lower(), data.get("baseScore")
        if severity not in ("critical", "high"):
            continue
        desc = next((d.get("value") for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
        score_txt = f" (CVSS {score})" if isinstance(score, int | float) else ""
        items.append({
            "source": "nvd",
            "external_id": cve,
            "title": clean(f"{cve}{score_txt} · {desc}", 300),
            "summary": clean(desc, 1000),
            "severity": severity,
            "exploited": False,
            "published_at": published,
            "url": f"https://nvd.nist.gov/vuln/detail/{cve}",
        })
    return items


def _get_json(url: str) -> dict:
    s = get_settings()
    handlers: list[Any] = []
    if s.egress_proxy:
        handlers.append(urllib.request.ProxyHandler({"https": s.egress_proxy, "http": s.egress_proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})  # noqa: S310
    with opener.open(req, timeout=60) as resp:  # noqa: S310 (https URLs from this module only)
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("feed larger than the size limit")
    return json.loads(body)


def _get_text(url: str) -> str:
    s = get_settings()
    handlers: list[Any] = []
    if s.egress_proxy:
        handlers.append(urllib.request.ProxyHandler({"https": s.egress_proxy, "http": s.egress_proxy}))
    opener = urllib.request.build_opener(*handlers)
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    with opener.open(req, timeout=60) as resp:  # noqa: S310 (https URLs from this package only)
        body = resp.read(MAX_BYTES + 1)
    if len(body) > MAX_BYTES:
        raise ValueError("feed larger than the size limit")
    return body.decode("utf-8", "replace")


def fetch_kev() -> dict:
    return _get_json(KEV_URL)


def _day(value: Any):
    try:
        return _date(str(value or "")).date()
    except ValueError:
        return None


def parse_kev_all(doc: dict) -> list[dict]:
    """Every catalogue entry (for matching host vulnerabilities), not only the newest shown as feed items."""
    out = []
    for v in doc.get("vulnerabilities", []):
        cve = clean(v.get("cveID"), 32)
        if not _CVE.match(cve):
            continue
        out.append({"cve": cve, "date_added": _day(v.get("dateAdded")), "due_date": _day(v.get("dueDate")),
                    "ransomware": str(v.get("knownRansomwareCampaignUse", "")).lower() == "known",
                    "product": clean(f"{v.get('vendorProject', '')} {v.get('product', '')}", 200),
                    "name": clean(v.get("vulnerabilityName"), 300)})
    return out


def store_kev(db: Session, source: str, doc: dict) -> int:
    from .models import Kev
    doc = doc if isinstance(doc, dict) else {}
    rows = parse_kev_all(doc)
    if rows:
        for i in range(0, len(rows), 1000):
            stmt = insert(Kev).values(rows[i:i + 1000])
            db.execute(stmt.on_conflict_do_update(index_elements=["cve"], set_={
                k: stmt.excluded[k] for k in ("date_added", "due_date", "ransomware", "product", "name")}))
    return store(db, source, parse_kev(doc))


def fetch_nvd(days: int, severities: tuple[str, ...] = ("CRITICAL", "HIGH")) -> list[dict]:
    end = datetime.now(UTC)
    start = end - timedelta(days=days)
    items: list[dict] = []
    for sev in severities:
        q = urllib.parse.urlencode({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "pubEndDate": end.strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            "cvssV3Severity": sev,
            "resultsPerPage": 200,
        })
        items += parse_nvd(_get_json(f"{NVD_URL}?{q}"))
        time.sleep(7)  # NVD's public rate limit is 5 requests per 30 s without an API key
    return items


def store(db: Session, source: str, items: Iterable[dict]) -> int:
    now = datetime.now(UTC)
    n = 0
    for item in items:
        stmt = insert(FeedItem).values(**item, retrieved_at=now)
        db.execute(stmt.on_conflict_do_update(
            index_elements=["source", "external_id"],
            set_={k: stmt.excluded[k] for k in ("title", "summary", "severity", "exploited", "published_at", "url",
                                                 "retrieved_at")}))
        n += 1
    _status(db, source, success=True, count=n)
    return n


def _status(db: Session, source: str, *, success: bool, count: int = 0, error: str | None = None,
            customer: int | None = None) -> None:
    """Record a run of one source. The row belongs to the session's customer; a platform session writes the
    platform's row (a shared feed) unless it names the customer whose source this is."""
    now = datetime.now(UTC)
    values: dict[str, Any] = {"source": source, "last_attempt": now}
    if success:
        values.update(last_success=now, last_error=None, items_total=count)
    else:
        values.update(last_error=clean(error, 500))
    key = {"customer_id": customer} if customer is not None else {}
    stmt = insert(FeedStatus).values(**values, **key)
    db.execute(stmt.on_conflict_do_update(index_elements=["source", "customer_id"],
                                          set_={k: v for k, v in values.items() if k != "source"}))


def _store_indicators(db: Session, source: str, items: list[dict]) -> int:
    from . import intel
    if not items and source != "misp":  # MISP may have no IDS-flagged attributes yet
        raise ValueError("feed returned no usable indicators")
    n = intel.store(db, source, items)
    _status(db, source, success=True, count=n)
    return n


RETRY_SECONDS = 300


# Integrations page switches owned by this worker, and the feed sources each one covers
GROUPS = {"public_feeds": ("cisa_kev", "nvd"), "indicator_feeds": ("feodo", "spamhaus_drop"), "misp": ("misp",)}


def _jobs() -> list[tuple[str, Any, Any]]:
    s = get_settings()
    from . import integrations, intel
    from .db import _sessionmaker
    with _sessionmaker()() as db:
        pf = integrations.settings(db, "public_feeds")       # editable on the Integrations page
    days = int(pf.get("nvd_days") or s.feed_nvd_days)
    sevs = ("CRITICAL",) if pf.get("nvd_severity") == "critical" else ("CRITICAL", "HIGH")
    jobs: list[tuple[str, Any, Any]] = []
    if pf.get("kev", 1):
        jobs.append(("cisa_kev", fetch_kev, store_kev))
    if pf.get("nvd", 1):
        jobs.append(("nvd", lambda: fetch_nvd(days, sevs), store))
    if s.feed_indicators:
        jobs += [("feodo", lambda: intel.parse_feodo(json.loads(_get_text(intel.FEODO_URL))), _store_indicators),
                 ("spamhaus_drop", lambda: intel.parse_drop(_get_text(intel.DROP_URL)), _store_indicators)]
    if intel.misp_available():
        jobs.append(("misp", intel.fetch_misp, _store_indicators))
    return jobs


def _switched_on() -> set[str]:
    from . import integrations
    from .db import _sessionmaker
    with _sessionmaker()() as db:
        return {src for g, srcs in GROUPS.items() if integrations.enabled(db, g) for src in srcs}


def run_once(only: tuple[str, ...] | None = None) -> dict[str, str]:
    """Fetch every switched-on feed (or only the given sources, for a connection test)."""
    from .db import _sessionmaker
    result = {}
    on = set(only) if only is not None else _switched_on()
    for source, fetch, save in _jobs():
        if source not in on:
            continue
        db = _sessionmaker()()
        try:
            n = save(db, source, fetch())
            db.commit()
            result[source] = f"ok ({n} items)"
            log.info("feed %s: %d items", source, n)
        except Exception as exc:  # noqa: BLE001 (one failing feed must not stop the others)
            db.rollback()
            _status(db, source, success=False, error=f"{type(exc).__name__}: {exc}")
            db.commit()
            result[source] = f"failed: {type(exc).__name__}: {exc}"
            log.warning("feed %s failed: %s", source, exc)
        finally:
            db.close()
    return result


def answer_tests() -> None:
    """Run a requested connection test for one of this worker's integrations (fetches that group now)."""
    from . import integrations
    from .db import _sessionmaker
    for group, sources in GROUPS.items():
        with _sessionmaker()() as db:
            r = integrations.take_test(db, group)
            if r is None:
                continue
            available = {j[0] for j in _jobs()}
            if not set(sources) & available:
                integrations.report_test(db, r, False, "Not set up on this deployment (see its deploy step)")
                continue
            result = run_once(tuple(s for s in sources if s in available))
            ok = all(v.startswith("ok") for v in result.values())
            integrations.report_test(db, r, ok, "; ".join(f"{k}: {v}" for k, v in result.items()))


def healthy() -> bool:
    from sqlalchemy import func, select

    from .db import _sessionmaker
    if not _switched_on():
        return True   # every feed switched off on purpose
    db = _sessionmaker()()
    try:
        last = db.execute(select(func.max(FeedStatus.last_attempt))).scalar_one_or_none()
    finally:
        db.close()
    window = timedelta(seconds=max(_group_intervals().values(), default=3600) * 2 + 900)
    return last is not None and datetime.now(UTC) - last < window


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if healthy() else 1
    if "--once" in argv:
        result = run_once()
        for k, v in result.items():
            print(f"{k}: {v}")
        return 0 if all(v.startswith("ok") for v in result.values()) else 1
    from . import integrations
    last: dict[str, float] = {}      # monotonic time of each integration's last fetch (failed ones retry sooner)
    added: dict[int | None, dict[str, float]] = {}   # the same for added integrations, per customer (None: shared)
    last_auto = 0.0
    while True:
        try:
            answer_tests()
        except Exception as exc:  # noqa: BLE001 (a failed test must not stop the worker)
            log.warning("connection test failed: %s", exc)
        now = time.monotonic()
        for group, interval in _group_intervals().items():
            if now - last.get(group, -1e12) >= interval:
                result = run_once(GROUPS[group])
                ok = all(v.startswith("ok") for v in result.values())
                # After a failure (for example the proxy restarting during a deploy) try again in 5 minutes.
                last[group] = now if ok else now - interval + min(interval, RETRY_SECONDS)
        _added_round(added)
        if time.monotonic() - last_auto >= 60:
            last_auto = time.monotonic()
            _minute_round()
        integrations.wait(30, None, step=2, lookups=True)


def _minute_round() -> None:
    """Once a minute, for each customer on its own: automatic lookups for its incidents, its escalation timers,
    messages to its own notification channels, and the platform's health as that customer depends on it. One
    customer's incidents never reach another customer's channel, and one customer's failure does not stop the
    next."""
    from . import integrations, notify, platform_health, sources
    from .db import customer_scope
    for cid in _safe(integrations.customer_ids, "customer list") or []:
        with customer_scope(cid):
            _safe(lambda db: sources.auto_lookups(db), f"automatic lookups (customer {cid})")
            # Escalation timers and messages to the notification channels (Microsoft Teams)
            done = _safe(notify.run, f"escalation timers and notifications (customer {cid})")
            if done and any(done.values()):
                log.info("escalation and notifications (customer %s): %s", cid, done)
            # The platform itself: OpenBao sealed, silent sources and agents, posted when new or resolved
            ph = _safe(platform_health.run, f"platform health (customer {cid})")
            if ph and (ph["announced"] or ph["recovered"]):
                log.info("platform health (customer %s): %s", cid, ph)


def _group_intervals() -> dict[str, float]:
    """Built-in feed groups that are switched on, with their fetch interval (Integrations page, else site.env)."""
    from . import integrations
    from .db import _sessionmaker
    default = max(15, get_settings().feed_interval_minutes)
    with _sessionmaker()() as db:
        return {g: max(15, int(integrations.settings(db, g).get("interval_minutes") or default)) * 60
                for g in GROUPS if integrations.enabled(db, g)}


def _safe(fn, what: str):
    from .db import _sessionmaker
    with _sessionmaker()() as db:
        try:
            return fn(db)
        except Exception as exc:  # noqa: BLE001 (keep the worker running)
            db.rollback()
            log.warning("%s failed: %s", what, exc)
            return None


def _added_round(last: dict[int | None, dict[str, float]]) -> None:
    """Integrations added on the page: tests, waiting lookups and scheduled imports. First the services every
    customer shares (reputation lookups, feeds by URL), once, for the whole platform. Then each customer's own
    sources (breach checks, email DNS, attack surface, cloud accounts), with that customer's settings and
    credentials, stored as that customer's data. One customer's failure does not stop the next."""
    from . import integrations, sources
    from .db import customer_scope
    _added_turn(last.setdefault(None, {}), True, "shared")
    _safe(sources.process_lookups, "indicator lookups")
    for cid in _safe(integrations.customer_ids, "customer list") or []:
        with customer_scope(cid):
            _added_turn(last.setdefault(cid, {}), False, f"customer {cid}")


def _added_turn(last: dict[str, float], shared: bool, who: str) -> None:
    from . import sources
    _safe(lambda db: sources.answer_tests(db, shared), f"tests of added integrations ({who})")
    now = time.monotonic()
    for name in _safe(lambda db: sources.feeds_due(db, last, now, shared), f"feed schedule ({who})") or []:
        ok = _safe(lambda db, n=name: sources.run_feed(db, n), f"feed {name} ({who})")
        interval = _safe(lambda db, n=name: sources.interval(db, n), "feed interval") or RETRY_SECONDS
        last[name] = now if ok else now - interval + min(interval, RETRY_SECONDS)   # retry a failure in 5 minutes


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
