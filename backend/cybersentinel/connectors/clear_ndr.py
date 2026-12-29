"""Clear NDR connector (container cs-ndr, module 8). Read-only: GET requests with the API token of a Clear NDR
user (Scirius REST API, "Authorization: Token ...").

Every minute it reads new Suricata alerts (/rest/rules/es/alerts_tail/, oldest first from the last one seen) and
keeps those at or above the chosen severity as alerts: Suricata severity 1 is high, 2 medium, 3 low. Everything else
(flows, protocol events, lower-severity alerts) stays in Clear NDR. Nothing is ever changed in Clear NDR.

Run:  python -m cybersentinel.connectors.clear_ndr            (loop)
      python -m cybersentinel.connectors.clear_ndr --health   (exit 0 if the loop is alive)
"""

import json
import logging
import re
import sys
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..feeds import clean
from ..models import ConnectorStatus
from . import lan
from .wazuh import NotJson, PinError, PinnedClient

log = logging.getLogger("cybersentinel.connectors.clear_ndr")
NAME = "clear_ndr"
PAGE = 100
MAX_PAGES = 20            # per pass (2,000 alerts a minute); the next pass continues from the last one
MAX_RAW = 16 * 1024
BACKFILL = timedelta(hours=24)  # first run reads the last day
SLICE_MS = 15 * 60 * 1000       # windows small enough to stay under the API's 10,000-result paging limit
OVERLAP_MS = 5 * 60 * 1000      # re-read the last 5 minutes each pass (late-indexed alerts); duplicates are ignored
MAX_SLICES = 40                 # per pass; a backlog continues on the next pass
MAX_DOCS = 20000
API = "/rest/"
ALERTS = "rules/es/alerts_tail/"


def api_base(value: Any) -> str:
    """The API path prefix: /rest/ by default; another path only when a proxy in front (SSO) needs one."""
    v = str(value or "").strip()
    v = "/" + v.strip("/") + "/" if v.strip("/") else API
    return v if re.fullmatch(r"(/[A-Za-z0-9_.-]+)+/", v) and ".." not in v else API


def _ts(doc: dict) -> datetime | None:
    v = doc.get("@timestamp") or doc.get("timestamp")
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _list(v: Any) -> list[str]:
    if not isinstance(v, list):
        v = [v] if v else []
    return [clean(x, 64) for x in v[:10] if x]


def level_for(severity: int, blocked: bool) -> int:
    base = {1: 10, 2: 7, 3: 4}.get(severity, 3)
    return base - 2 if blocked else base


def normalise(doc: dict, max_severity: int = 2) -> dict | None:
    """One alert document (EVE JSON) as an alert row, or None when below the chosen severity. Pure function."""
    al = doc.get("alert") or {}
    if doc.get("event_type", "alert") != "alert" or not isinstance(al, dict):
        return None
    try:
        sev = int(al.get("severity") or 3)
    except (TypeError, ValueError):
        sev = 3
    ts = _ts(doc)
    if sev > max_severity or ts is None:
        return None
    blocked = str(al.get("action") or "").lower() == "blocked"
    level = level_for(sev, blocked)
    meta = al.get("metadata") if isinstance(al.get("metadata"), dict) else {}
    src, dst = doc.get("src_ip"), doc.get("dest_ip")
    sp, dp = doc.get("src_port"), doc.get("dest_port")
    proto = "/".join(x for x in (str(doc.get("proto") or ""), str(doc.get("app_proto") or "")) if x and x != "failed")
    where = f"{src}{':' + str(sp) if sp else ''} -> {dst}{':' + str(dp) if dp else ''}{' ' + proto if proto else ''}"
    raw = {k: v for k, v in doc.items() if k not in ("payload", "packet", "payload_printable", "_id")}
    if len(json.dumps(raw, default=str)) > MAX_RAW:
        raw = {k: raw.get(k) for k in ("timestamp", "src_ip", "src_port", "dest_ip", "dest_port", "proto", "app_proto",
                                        "alert", "host", "in_iface", "flow_id", "community_id") if k in raw}
    host = doc.get("host")
    if isinstance(host, dict):
        host = host.get("name")
    return {
        "source": NAME,
        "external_id": clean(doc.get("_id"), 200) or lan.external_id(doc.get("flow_id"), al.get("signature_id"), ts),
        "ts": ts,
        "severity": "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 5 else "low",
        "level": level,
        "rule_id": clean(f"sid-{al.get('signature_id') or '?'}", 32),
        "rule_description": clean(al.get("signature"), 300) or "Clear NDR alert",
        "rule_groups": ["clear_ndr", *([clean(al.get("category"), 64)] if al.get("category") else []),
                        *(["blocked"] if blocked else [])],
        "mitre_ids": _list(meta.get("mitre_technique_id")),
        "mitre_tactics": _list(meta.get("mitre_tactic_name")),
        "agent_id": None,
        "agent_name": clean(host, 128) or None,
        "agent_ip": None,
        "src_ip": clean(src, 64) or None,
        "location": clean(where, 300) or None,
        "raw": raw,
    }


HEADERS = {"Accept": "application/json", "Content-Type": "application/json"}   # Content-Type: the API asks for it


def _explain(e: NotJson, path: str) -> str:
    """What a non-JSON answer from Clear NDR most likely means, with the answer itself so it can be checked."""
    loc = e.location.lower()
    if 300 <= e.status < 400 and ("login" in loc or "accounts" in loc):
        why = ("Clear NDR sent the request to its login page, so the API token was not accepted: create the token "
               "again (account settings, Edit Token, Regenerate) and paste the whole value")
    elif e.status in (401, 403):
        why = "Clear NDR refused the API token: check the token and that its user may view events"
    elif e.html and e.status == 200 and "login" in (e.title + e.snippet).lower():
        why = "Clear NDR answered with its login page, so the API token was not accepted"
    elif e.html and e.status == 200:
        why = (f"Clear NDR answered {path} with a web page instead of the API: this address may serve the web "
               "interface but not the REST API, or a proxy in front of it rewrites the path")
    elif e.status >= 500:
        why = f"Clear NDR had an internal error on {path} (its Elasticsearch may be down or still starting)"
    else:
        why = f"Clear NDR did not answer {path} with data"
    return f"{why}. Answer: {e}"


def _get(c: PinnedClient, token: str, params: dict, base: str = API) -> dict:
    path = base + ALERTS
    try:
        status, body = c.request("GET", f"{path}?{urllib.parse.urlencode(params)}",
                                 {**HEADERS, "Authorization": f"Token {token}"})
    except NotJson as e:
        raise RuntimeError(_explain(e, path)) from None
    if status in (401, 403):
        raise PermissionError(f"Clear NDR refused the API token ({status}): check the token and that its user may "
                              "view events")
    if status == 404:
        raise RuntimeError(f"this Clear NDR has no alert API at {path}")
    if status != 200 or not isinstance(body, dict):
        what = type(body).__name__ if body is not None else "an empty body"
        raise RuntimeError(f"Clear NDR answered HTTP {status} with {what}"
                           f"{': ' + clean(json.dumps(body), 200) if body else ''}")
    return body


def _probe_root(c: PinnedClient, token: str, base: str = API) -> str:
    """After a failed alert read: does the API root answer with JSON? Tells a wrong path from a wrong token."""
    try:
        status, body = c.request("GET", base, {**HEADERS, "Authorization": f"Token {token}"})
    except NotJson as e:
        return f" Check of the API root {base}: {e}"
    except (OSError, ValueError) as e:
        return f" Check of the API root {base} failed: {str(e)[:150]}"
    keys = ", ".join(list(body)[:8]) if isinstance(body, dict) else type(body).__name__
    return f" Check of the API root {base}: HTTP {status}, JSON ({keys})."


def read_alerts(c: PinnedClient, token: str, since_ms: int, base: str = API, until_ms: int | None = None,
                max_pages: int = MAX_PAGES) -> tuple[list[dict], int, bool]:
    """Alerts from since_ms to until_ms. Returns (documents, total in the window, whether the read stopped short)."""
    out: list[dict] = []
    total = 0
    params: dict[str, Any] = {"from_date": since_ms, "page_size": PAGE, "ordering": "@timestamp"}
    if until_ms is not None:
        params["to_date"] = until_ms
    for page in range(1, max_pages + 1):
        body = _get(c, token, {**params, "page": page}, base)
        total = int(body.get("count") or 0)
        rows = [r for r in body.get("results") or [] if isinstance(r, dict)]
        out += rows
        if not body.get("next") or len(rows) < PAGE:
            return out, total, False
        if page * PAGE >= 10000:
            break
    return out, total, True


def read_slice(c: PinnedClient, token: str, lo: int, hi: int, base: str = API,
               depth: int = 0) -> tuple[list[dict], bool]:
    """One time slice, whole. The API pages through 10,000 alerts at most: a busier slice is read again as two
    halves (down to two seconds), so its later alerts are not cut off. Returns (documents, still cut)."""
    docs, _, stopped = read_alerts(c, token, lo, base, hi, max_pages=100)
    if not stopped or depth >= 6 or hi - lo < 2000:
        return docs, stopped
    mid = (lo + hi) // 2
    a, cut_a = read_slice(c, token, lo, mid, base, depth + 1)
    b, cut_b = read_slice(c, token, mid, hi, base, depth + 1)
    return a + b, cut_a or cut_b


def _base(db: Session) -> str:
    from .. import integrations
    return api_base(integrations.settings(db, NAME).get("api_path"))


def _max_severity(db: Session) -> int:
    from .. import integrations
    v = str(integrations.settings(db, NAME).get("min_severity") or "2 (medium)")
    return int(v[0]) if v[:1].isdigit() else 2


def poll(db: Session, creds: dict) -> dict:
    """Read Clear NDR in 15-minute slices from the cursor to now (24 hours back on the first run), whatever order the
    API returns them in; each pass re-reads the last minutes so alerts indexed late are not missed (stored once)."""
    targets = [x for x in lan.wanted(db, NAME) if x in lan.applied(db, NAME)]
    if not targets:
        raise RuntimeError("the firewall does not allow the Clear NDR address yet")
    token = creds.get("api_token") or ""
    if not token:
        raise PermissionError("API token missing")
    ip, port = targets[0]
    c = lan.client(ip, port, creds)
    base = _base(db)
    prev = db.get(ConnectorStatus, NAME)
    pd = (prev.detail or {}) if prev else {}
    now = datetime.now(UTC)
    now_ms = int(now.timestamp() * 1000)
    start = now_ms - int(BACKFILL.total_seconds() * 1000)
    cursor = int(pd.get("cursor") or start)
    if not pd.get("backfilled"):
        cursor = min(cursor, start)                      # once: the full day, also for installs that began with 1 hour
    sev = _max_severity(db)
    read = new = slices = 0
    short = int(pd.get("short_slices") or 0)
    pos = max(start - int(timedelta(days=6).total_seconds() * 1000), cursor - OVERLAP_MS)
    while pos < now_ms and slices < MAX_SLICES and read < MAX_DOCS:
        end = min(now_ms, pos + SLICE_MS)
        docs, stopped = read_slice(c, token, pos, end, base)
        short += 1 if stopped else 0
        rows = [r for r in (normalise(d, sev) for d in docs) if r]
        new += lan.store_alerts(db, list({r["external_id"]: r for r in rows}.values()))
        db.commit()
        read += len(docs)
        slices += 1
        pos = end
    cursor = max(cursor, pos)
    detail = {"new_alerts": new, "alerts_read": read, "cursor": cursor, "address": f"{ip}:{port}",
              "backfilled": True, "short_slices": short,
              "catching_up": cursor < now_ms - SLICE_MS, "severity_copied": sev,
              "day_total": pd.get("day_total"), "day_total_at": pd.get("day_total_at")}
    if not pd.get("day_total_at") or now_ms - int(pd["day_total_at"]) > 3600_000:
        try:                                             # hourly: how many alerts Clear NDR itself holds for the day
            body = _get(c, token, {"from_date": now_ms - 86400_000, "to_date": now_ms, "page_size": 1, "page": 1}, base)
            detail.update(day_total=int(body.get("count") or 0), day_total_at=now_ms)
        except (OSError, RuntimeError, ValueError) as e:
            log.info("clear_ndr: day count failed: %s", e)
    lan.incidents_after(db, new)
    return detail


def connection_test(db: Session) -> tuple[bool, str, dict]:
    from .. import integrations
    from ..vault import VaultError, read_kv
    try:
        creds = read_kv(integrations.vault_path(db, NAME))
    except VaultError:
        creds = {}
    ok, msg, extra, targets = lan.precheck(db, NAME, creds)
    if not ok:
        return False, msg, extra
    if not creds.get("api_token"):
        return False, "Certificate trusted. Now enter the API token and save", extra
    ip, port = targets[0]
    c = lan.client(ip, port, creds, timeout=15)
    since = int((datetime.now(UTC) - timedelta(hours=24)).timestamp() * 1000)
    base = _base(db)
    try:
        body = _get(c, creds["api_token"], {"from_date": since, "page_size": 1, "page": 1}, base)
    except PinError as e:
        return False, str(e)[:480], extra
    except (OSError, PermissionError, RuntimeError, ValueError) as e:
        return False, (str(e)[:700] + _probe_root(c, creds["api_token"], base))[:1000], extra
    return True, (f"Connected to Clear NDR at {ip}:{port} read-only; {int(body.get('count') or 0):,} alerts in the "
                  "last 24 hours (all severities)."), extra


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    lan.loop(NAME, poll, connection_test, poll_seconds=60)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
