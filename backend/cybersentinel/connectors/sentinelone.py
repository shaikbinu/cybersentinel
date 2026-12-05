"""SentinelOne connector (container cs-s1, module 8). Read-only: GET requests to the SentinelOne management console
API with the token of a service user that has the Viewer role.

- Threats: new threats every minute (oldest first from the last one seen), stored as alerts. Malicious and not
  mitigated opens an incident on its own (level 12); mitigated or suspicious threats are kept at lower levels for
  the correlations. Threats an analyst marked as false positive are skipped.
- Agents: the agent list every 15 minutes, stored as endpoints (name, IP, OS, version, connected or not).

The console is on the internet: requests go through the egress proxy, and only to the console host after an
administrator approved it on the Integrations page (Internet access). Nothing is ever changed in SentinelOne: no
mitigation, no isolation, no exclusion.

Run:  python -m cybersentinel.connectors.sentinelone            (loop)
      python -m cybersentinel.connectors.sentinelone --health   (exit 0 if the loop is alive)
"""

import json
import logging
import sys
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..feeds import clean
from ..models import ConnectorStatus, Endpoint
from ..providers import ServiceError, http
from . import lan

log = logging.getLogger("cybersentinel.connectors.sentinelone")
NAME = "sentinelone"
API = "/web/api/v2.1"
PAGE = 100
MAX_PAGES = 10
MAX_RAW = 16 * 1024
BACKFILL = timedelta(hours=24)
AGENTS_EVERY = 15 * 60
_last_agents: list[float | None] = [None]   # monotonic time of the last agent pass (None: not yet)


def base_url(db: Session) -> str:
    from .. import integrations
    u = urllib.parse.urlsplit(str(integrations.settings(db, NAME).get("console_url") or ""))
    return f"https://{u.hostname}" if u.scheme == "https" and u.hostname else ""


def _ts(v: Any) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def level_for(confidence: str, mitigated: bool) -> int:
    if confidence == "malicious":
        return 10 if mitigated else 12
    return 6 if mitigated else 8


def normalise(t: dict) -> dict | None:
    """One threat as an alert row, or None (false positive, no date). Pure function."""
    info = t.get("threatInfo") or {}
    agent = t.get("agentRealtimeInfo") or {}
    det = t.get("agentDetectionInfo") or {}
    ts = _ts(info.get("createdAt") or t.get("createdAt"))
    if ts is None or str(info.get("analystVerdict") or "").lower() == "false_positive":
        return None
    confidence = str(info.get("confidenceLevel") or "suspicious").lower()
    status = str(info.get("mitigationStatus") or "").lower()
    mitigated = status in ("mitigated", "marked_as_benign")
    level = level_for(confidence, mitigated)
    tactics, techniques = [], []
    for ind in t.get("indicators") or []:
        for tac in (ind or {}).get("tactics") or []:
            if tac.get("name"):
                tactics.append(clean(tac["name"], 64))
            for tech in tac.get("techniques") or []:
                n = str((tech or {}).get("name") or "")
                if n[:1] == "T" and n[1:2].isdigit():
                    techniques.append(clean(n.split()[0], 16))
    raw = {"threatInfo": {k: info.get(k) for k in ("threatName", "classification", "confidenceLevel",
                                                    "mitigationStatus", "analystVerdict", "incidentStatus", "sha1",
                                                    "sha256", "filePath", "initiatedBy", "engines", "storyline")},
           "agent": {k: agent.get(k) for k in ("agentComputerName", "agentId", "agentOsName", "siteName", "groupName")},
           "ip": det.get("agentIpV4"), "external_ip": det.get("externalIp")}
    if len(json.dumps(raw, default=str)) > MAX_RAW:
        raw["threatInfo"]["filePath"] = str(info.get("filePath") or "")[:500]
    ip = str(det.get("agentIpV4") or "").split(",")[0].strip()
    name = clean(info.get("threatName"), 160) or "threat"
    return {
        "source": NAME,
        "external_id": clean(t.get("id") or info.get("threatId"), 200) or lan.external_id(name, ts),
        "ts": ts,
        "severity": "critical" if level >= 12 else "high" if level >= 8 else "medium",
        "level": level,
        "rule_id": clean(f"s1-{(info.get('classification') or 'threat').lower()}", 32),
        "rule_description": clean(f"SentinelOne: {name} ({info.get('classification') or 'threat'}, {confidence}, "
                                  f"{status.replace('_', ' ') or 'status unknown'})", 300),
        "rule_groups": ["sentinelone", confidence, *([clean(info.get("classification"), 32).lower()]
                                                     if info.get("classification") else [])],
        "mitre_ids": list(dict.fromkeys(techniques))[:20],
        "mitre_tactics": list(dict.fromkeys(tactics))[:20],
        "agent_id": clean(agent.get("agentId"), 32) or None,
        "agent_name": clean(agent.get("agentComputerName"), 128) or None,
        "agent_ip": clean(ip, 64) or None,
        "src_ip": None,
        "location": clean(info.get("filePath"), 300) or None,
        "raw": raw,
    }


def _get(base: str, token: str, path: str, params: dict) -> dict:
    status, data = http("GET", f"{base}{API}{path}?{urllib.parse.urlencode(params)}",
                        {"Authorization": f"ApiToken {token}"})
    if status in (401, 403):
        raise PermissionError(f"SentinelOne refused the API token ({status}): check the token and that its user "
                              "has the Viewer role")
    if status != 200:
        raise RuntimeError(f"SentinelOne answered {status} for {path}")
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        raise RuntimeError("SentinelOne sent an answer that is not JSON") from None
    if not isinstance(doc, dict):
        raise RuntimeError("SentinelOne sent an unexpected answer")
    return doc


def read_threats(base: str, token: str, since: datetime) -> list[dict]:
    out: list[dict] = []
    cursor = None
    params = {"createdAt__gt": since.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "sortBy": "createdAt", "sortOrder": "asc",
              "limit": PAGE}
    for _ in range(MAX_PAGES):
        doc = _get(base, token, "/threats", {**params, **({"cursor": cursor} if cursor else {})})
        out += [x for x in doc.get("data") or [] if isinstance(x, dict)]
        cursor = (doc.get("pagination") or {}).get("nextCursor")
        if not cursor:
            break
    return out


def pull_agents(db: Session, base: str, token: str) -> int:
    now = datetime.now(UTC)
    count, cursor = 0, None
    for _ in range(200):     # 1,000 per page
        doc = _get(base, token, "/agents", {"limit": 1000, **({"cursor": cursor} if cursor else {})})
        for a in doc.get("data") or []:
            if not isinstance(a, dict) or not a.get("id"):
                continue
            row = {"source": NAME, "external_id": clean(a.get("id"), 32),
                   "name": clean(a.get("computerName"), 128) or "?",
                   "ip": clean(a.get("lastIpToMgmt"), 64) or None,
                   "os": clean(f"{a.get('osName') or ''} {a.get('osRevision') or ''}", 128) or None,
                   "status": "active" if a.get("isActive") else clean(a.get("networkStatus"), 32) or "disconnected",
                   "version": clean(a.get("agentVersion"), 64) or None,
                   "groups": [g for g in (clean(a.get("siteName"), 64), clean(a.get("groupName"), 64)) if g],
                   "last_seen": _ts(a.get("lastActiveDate")) if a.get("lastActiveDate") else None, "updated_at": now}
            stmt = insert(Endpoint).values(row)
            changes = {k: stmt.excluded[k] for k in row if k not in ("source", "external_id")}
            db.execute(stmt.on_conflict_do_update(index_elements=["source", "external_id"], set_=changes))
            count += 1
        cursor = (doc.get("pagination") or {}).get("nextCursor")
        if not cursor:
            break
    else:
        db.commit()
        return count          # list cut short: keep agents not seen this time
    db.execute(delete(Endpoint).where(Endpoint.source == NAME, Endpoint.updated_at < now))
    db.commit()
    return count


def ready(db: Session) -> bool:
    from .. import integrations
    base = base_url(db)
    return bool(base) and integrations.egress_ready(db, NAME)[0]


def poll(db: Session, creds: dict) -> dict:
    base = base_url(db)
    token = creds.get("api_token") or ""
    if not token:
        raise PermissionError("API token missing")
    prev = db.get(ConnectorStatus, NAME)
    cur = _ts((prev.detail or {}).get("cursor") if prev else None) or datetime.now(UTC) - BACKFILL
    try:
        threats = read_threats(base, token, cur)
    except ServiceError as e:
        raise RuntimeError(str(e)) from None
    rows = [r for r in (normalise(t) for t in threats) if r]
    new = lan.store_alerts(db, list({r["external_id"]: r for r in rows}.values()))
    db.commit()
    stamps = [x for x in (_ts((t.get("threatInfo") or {}).get("createdAt") or t.get("createdAt")) for t in threats)
              if x]
    if stamps:
        cur = max(stamps)
    detail: dict[str, Any] = {"new_alerts": new, "threats_read": len(threats), "cursor": cur.isoformat(),
                              "console": base}
    if _last_agents[0] is None or time.monotonic() - _last_agents[0] >= AGENTS_EVERY:
        detail["agents"] = pull_agents(db, base, token)
        _last_agents[0] = time.monotonic()
    elif prev and (prev.detail or {}).get("agents") is not None:
        detail["agents"] = prev.detail["agents"]
    lan.incidents_after(db, new)
    return detail


def connection_test(db: Session) -> tuple[bool, str, dict]:
    from .. import integrations
    from ..vault import VaultError, read_kv
    base = base_url(db)
    if not base:
        return False, "Enter the SentinelOne console address first (https://...sentinelone.net)", {}
    ok, why = integrations.egress_ready(db, NAME)
    if not ok:
        return False, why, {}
    try:
        creds = read_kv(f"connectors/{NAME}")
    except VaultError as e:
        return False, str(e), {}
    if not creds.get("api_token"):
        return False, "Enter the API token and save", {}
    try:
        doc = _get(base, creds["api_token"], "/agents", {"limit": 1, "countOnly": "true"})
        day = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
        threats = _get(base, creds["api_token"], "/threats", {"limit": 1, "createdAt__gt": day})
    except (ServiceError, PermissionError, RuntimeError) as e:
        return False, str(e)[:480], {}
    agents = (doc.get("pagination") or {}).get("totalItems", "?")
    recent = (threats.get("pagination") or {}).get("totalItems", "?")
    host = urllib.parse.urlsplit(base).hostname
    return True, f"Connected to {host} read-only; {agents} agents, {recent} threats in the last 24 hours.", {}


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    lan.loop(NAME, poll, connection_test, poll_seconds=60, ready=ready)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
