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


def fetch_kev() -> list[dict]:
    return parse_kev(_get_json(KEV_URL))


def fetch_nvd(days: int) -> list[dict]:
    end = datetime.now(UTC)
    start = end - timedelta(days=days)
    items: list[dict] = []
    for sev in ("CRITICAL", "HIGH"):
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


def _status(db: Session, source: str, *, success: bool, count: int = 0, error: str | None = None) -> None:
    now = datetime.now(UTC)
    values: dict[str, Any] = {"source": source, "last_attempt": now}
    if success:
        values.update(last_success=now, last_error=None, items_total=count)
    else:
        values.update(last_error=clean(error, 500))
    stmt = insert(FeedStatus).values(**values)
    db.execute(stmt.on_conflict_do_update(index_elements=["source"],
                                          set_={k: v for k, v in values.items() if k != "source"}))


def _store_indicators(db: Session, source: str, items: list[dict]) -> int:
    from . import intel
    if not items and source != "misp":  # MISP may have no IDS-flagged attributes yet
        raise ValueError("feed returned no usable indicators")
    n = intel.store(db, source, items)
    _status(db, source, success=True, count=n)
    return n


RETRY_SECONDS = 300


def run_once() -> dict[str, str]:
    from .db import _sessionmaker
    s = get_settings()
    result = {}
    from . import intel
    jobs: list[tuple[str, Any, Any]] = [("cisa_kev", fetch_kev, store),
                                        ("nvd", lambda: fetch_nvd(s.feed_nvd_days), store)]
    if s.feed_indicators:
        jobs += [("feodo", lambda: intel.parse_feodo(json.loads(_get_text(intel.FEODO_URL))), _store_indicators),
                 ("spamhaus_drop", lambda: intel.parse_drop(_get_text(intel.DROP_URL)), _store_indicators)]
    if intel.misp_available():
        jobs.append(("misp", intel.fetch_misp, _store_indicators))
    for source, fetch, save in jobs:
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


def healthy() -> bool:
    from sqlalchemy import func, select

    from .db import _sessionmaker
    db = _sessionmaker()()
    try:
        last = db.execute(select(func.max(FeedStatus.last_attempt))).scalar_one_or_none()
    finally:
        db.close()
    window = timedelta(minutes=max(15, get_settings().feed_interval_minutes) * 2 + 15)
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
    interval = max(15, get_settings().feed_interval_minutes) * 60
    while True:
        result = run_once()
        # After a failure (for example the proxy restarting during a deploy) try again in 5 minutes.
        ok = all(v.startswith("ok") for v in result.values())
        time.sleep(interval if ok else min(interval, RETRY_SECONDS))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
