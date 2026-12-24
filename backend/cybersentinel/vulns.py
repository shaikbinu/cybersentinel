"""Vulnerabilities (Exposure module): what the Wazuh vulnerability detector found on each host, read-only.

Wazuh 4.8+ keeps the current state in the indexer, index pattern wazuh-states-vulnerabilities-*. The connector's
read-only indexer account needs the index permission "read" on that pattern (one change to its role in the Wazuh
dashboard). The whole state is read every few hours with a scroll and replaces the previous copy. CVEs that
attackers use are flagged from the full CISA Known Exploited Vulnerabilities catalogue (intel.kev).
"""

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .feeds import _status, clean
from .models import Kev, Vulnerability

log = logging.getLogger("cybersentinel.vulns")
SOURCE = "wazuh_vulns"
INDEX = "wazuh-states-vulnerabilities-*"
EVERY = timedelta(hours=4)
PAGE = 1000
MAX_ROWS = 300000
SEVERITIES = ("critical", "high", "medium", "low")
_CVE = re.compile(r"^(CVE-\d{4}-\d{4,7}|[A-Z]{2,10}-\d{4}-[\w-]{1,20})$")


def _ts(v: Any) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def normalise(src: dict, now: datetime) -> dict | None:
    """One wazuh-states-vulnerabilities document as a row. Pure function."""
    v = src.get("vulnerability") or {}
    agent = src.get("agent") or {}
    pkg = src.get("package") or {}
    os_ = ((src.get("host") or {}).get("os") or {})
    cve = clean(v.get("id"), 32).upper()
    if not _CVE.match(cve) or not agent.get("id"):
        return None
    sev = str(v.get("severity") or "").lower()
    score = (v.get("score") or {}).get("base")
    return {
        "source": "wazuh", "agent_id": clean(agent.get("id"), 64), "host": clean(agent.get("name"), 128) or "?",
        "os": clean(os_.get("full") or os_.get("name"), 128) or None, "cve": cve,
        "severity": sev if sev in SEVERITIES else "low" if sev in ("none", "") else "medium",
        "score": float(score) if isinstance(score, int | float) else None,
        "package": clean(pkg.get("name"), 200), "version": clean(pkg.get("version"), 100) or None,
        "published": _ts(v.get("published_at")), "detected_at": _ts(v.get("detected_at")),
        "description": clean(v.get("description"), 500) or None, "reference": clean(v.get("reference"), 500) or None,
        "updated_at": now,
    }


def read_wazuh(client, auth: str, now: datetime | None = None) -> list[dict]:
    """Every document of the vulnerability state index, by scroll. Raises PermissionError on 401/403."""
    now = now or datetime.now(UTC)
    status, body = client.request("POST", f"/{INDEX}/_search?scroll=2m&ignore_unavailable=true",
                                  {"Authorization": auth}, {"size": PAGE, "sort": ["_doc"],
                                                            "_source": ["agent", "package", "vulnerability", "host"]})
    if status in (401, 403):
        raise PermissionError("the Wazuh indexer account may not read wazuh-states-vulnerabilities-* (add index "
                              "permission 'read' on that pattern to its role)")
    if status != 200:
        raise RuntimeError(f"Wazuh indexer answered {status} for the vulnerability index")
    rows: list[dict] = []
    scroll = body.get("_scroll_id")
    while True:
        hits = (body.get("hits") or {}).get("hits") or []
        rows += [r for r in (normalise(h.get("_source") or {}, now) for h in hits) if r]
        if len(hits) < PAGE or not scroll or len(rows) >= MAX_ROWS:
            break
        status, body = client.request("POST", "/_search/scroll", {"Authorization": auth},
                                      {"scroll": "2m", "scroll_id": scroll})
        if status != 200:
            raise RuntimeError(f"Wazuh indexer answered {status} while paging vulnerabilities")
        scroll = body.get("_scroll_id") or scroll
    if scroll:
        try:
            client.request("DELETE", "/_search/scroll", {"Authorization": auth}, {"scroll_id": scroll})
        except Exception as exc:  # noqa: BLE001 (the scroll expires on its own)
            log.debug("scroll not cleared: %s", exc)
    return rows


def replace(db: Session, source: str, rows: list[dict]) -> int:
    """Replace the stored state of one source with this scan (duplicates by host, CVE and package dropped)."""
    uniq = {(r["agent_id"], r["cve"], r["package"]): r for r in rows}
    db.execute(delete(Vulnerability).where(Vulnerability.source == source))
    vals = list(uniq.values())
    for i in range(0, len(vals), 2000):
        db.execute(insert(Vulnerability).values(vals[i:i + 2000]).on_conflict_do_nothing())
    _status(db, SOURCE, success=True, count=len(vals))
    db.commit()
    return len(vals)


def due(db: Session, now: datetime | None = None) -> bool:
    from .models import FeedStatus
    now = now or datetime.now(UTC)
    st = FeedStatus.find(db, SOURCE)
    last = st.last_attempt if st else None
    return last is None or now - last >= EVERY


def kev_set(db: Session) -> dict[str, Kev]:
    return {k.cve: k for k in db.execute(select(Kev)).scalars()}


def by_cve(db: Session) -> list[dict]:
    """One row per CVE over every host, exploited first, then by severity and score."""
    kev = kev_set(db)
    rows = db.execute(select(Vulnerability.cve, func.array_agg(func.distinct(Vulnerability.severity)),
                             func.max(Vulnerability.score),
                             func.count(func.distinct(Vulnerability.host)),
                             func.array_agg(func.distinct(Vulnerability.package)),
                             func.max(Vulnerability.published), func.max(Vulnerability.description),
                             func.max(Vulnerability.reference))
                      .group_by(Vulnerability.cve)).all()
    rank = {s: i for i, s in enumerate(reversed(SEVERITIES))}
    out = []
    for cve, sevs, score, hosts, pkgs, pub, desc, ref in rows:
        k = kev.get(cve)
        sev = max(sevs or ["low"], key=lambda s: rank.get(s, 0))
        out.append({"cve": cve, "severity": sev, "score": score, "hosts": hosts,
                    "packages": sorted(p for p in (pkgs or []) if p)[:5], "published": pub, "description": desc,
                    "reference": ref, "exploited": k is not None, "ransomware": bool(k and k.ransomware),
                    "kev_added": k.date_added if k else None, "kev_due": k.due_date if k else None})
    return sorted(out, key=lambda r: (not r["exploited"], -rank.get(r["severity"], 0), -(r["score"] or 0),
                                      -r["hosts"], r["cve"]))
