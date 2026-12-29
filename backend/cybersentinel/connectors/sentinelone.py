"""SentinelOne connector (container cs-s1, module 8). Reading is GET requests to the SentinelOne management console
API with the token of a service user that has the Viewer role.

- Threats: new threats every minute (oldest first from the last one seen), stored as alerts. Malicious and not
  mitigated opens an incident on its own (level 12); mitigated or suspicious threats are kept at lower levels for
  the correlations. Threats an analyst marked as false positive are skipped.
- Agents: the agent list every 15 minutes, stored as endpoints (name, IP, OS, version, connected or not).

The console is on the internet: requests go through the egress proxy, and only to the console host after an
administrator approved it on the Integrations page (Internet access).

Changes in SentinelOne: none, unless an administrator stored a second token (response_token) and switched isolation
on. Then act() sends exactly two kinds of request, each for one agent and only for a request approved on the Response
page (response.carry_out): disconnect from network, and reconnect. Never a mitigation, an exclusion, an uninstall or
a policy change, and never with the reading token.

Run:  python -m cybersentinel.connectors.sentinelone            (loop)
      python -m cybersentinel.connectors.sentinelone --health   (exit 0 if the loop is alive)
"""

import json
import logging
import re
import sys
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..db import scope_of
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
BACKFILL = timedelta(days=30)   # first run (and once after upgrade): threats and STAR alerts of the last 30 days
AGENTS_EVERY = 15 * 60
COUNTS_EVERY = 60 * 60
_last_agents: dict = {}     # per customer (scope): monotonic time of the last agent pass
_last_counts: dict = {}
STAR_LEVEL = {"critical": 12, "high": 10, "medium": 8, "low": 8, "info": 8}     # high at least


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
    """Every SentinelOne threat is high at least (SB, 6 Dec): critical when malicious and not mitigated."""
    if confidence == "malicious":
        return 10 if mitigated else 12
    return 8 if mitigated else 10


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


def normalise_star(t: dict) -> dict | None:
    """One STAR / custom detection alert (cloud-detection/alerts) as an alert row. Pure function, tolerant of
    missing fields."""
    info = t.get("alertInfo") or {}
    rule = t.get("ruleInfo") or {}
    agent = t.get("agentRealtimeInfo") or {}
    det = t.get("agentDetectionInfo") or {}
    proc = t.get("sourceProcessInfo") or {}
    ts = _ts(info.get("createdAt") or t.get("createdAt"))
    if ts is None or str(info.get("analystVerdict") or "").lower() == "false_positive":
        return None
    sev = str(rule.get("severity") or "medium").lower()
    level = STAR_LEVEL.get(sev, 8)
    name = clean(rule.get("name"), 160) or "detection rule"
    host = clean(agent.get("name") or det.get("name"), 128) or None
    aid = clean(info.get("alertId") or t.get("id"), 200)
    return {
        "source": NAME, "external_id": f"star-{aid}" if aid else lan.external_id(name, ts), "ts": ts,
        "severity": "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 5 else "low",
        "level": level, "rule_id": "s1-star",
        "rule_description": clean(f"SentinelOne detection rule: {name} ({sev}, "
                                  f"{str(info.get('incidentStatus') or 'unresolved').lower()})", 300),
        "rule_groups": ["sentinelone", "star", sev], "mitre_ids": [], "mitre_tactics": [],
        "agent_id": clean(agent.get("id"), 32) or None, "agent_name": host, "agent_ip": None, "src_ip": None,
        "location": clean(proc.get("commandline") or proc.get("filePath") or proc.get("name"), 300) or None,
        "raw": {"alertInfo": {k: info.get(k) for k in ("alertId", "incidentStatus", "analystVerdict", "eventType",
                                                        "source")},
                "ruleInfo": {k: rule.get(k) for k in ("id", "name", "severity", "queryType")}, "agent": host},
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


ACTIONS = ("disconnect", "connect")         # the only changes this connector can ask SentinelOne for
_AGENT_ID = re.compile(r"[A-Za-z0-9]{1,32}")


def act(base: str, token: str, what: str, agent_id: str) -> int:
    """Disconnect one agent from the network, or reconnect it. Returns how many agents SentinelOne says it changed.

    The filter always names exactly one agent id: an empty filter would mean every agent, so the id is checked
    before anything is sent."""
    if what not in ACTIONS:
        raise RuntimeError(f"not sent: {what} is not an action this connector performs")
    if not base or not token:
        raise RuntimeError("not sent: the console address or the response token is missing")
    if not isinstance(agent_id, str) or not _AGENT_ID.fullmatch(agent_id):
        raise RuntimeError("not sent: the SentinelOne agent id is not valid")
    body = json.dumps({"filter": {"ids": [agent_id]}}).encode()
    try:
        status, data = http("POST", f"{base}{API}/agents/actions/{what}",
                            {"Authorization": f"ApiToken {token}", "Content-Type": "application/json"}, body)
    except ServiceError as e:
        raise RuntimeError(f"SentinelOne did not answer ({e}); check the computer in the SentinelOne console before "
                           "trying again") from None
    if status in (401, 403):
        raise PermissionError(f"SentinelOne refused the response token ({status}): check the token and that its "
                              "user may disconnect and reconnect endpoints")
    if status != 200:
        raise RuntimeError(f"SentinelOne answered {status} to {what}")
    try:
        doc = json.loads(data or b"{}")
        affected = (doc.get("data") or {}).get("affected")
    except (ValueError, AttributeError):
        raise RuntimeError("SentinelOne sent an answer that is not understood; check the computer in the "
                           "SentinelOne console") from None
    return affected if isinstance(affected, int) and not isinstance(affected, bool) else -1


def respond(db: Session, base: str, creds: dict) -> dict | None:
    """Carry out what was approved on the Response page. None when no response token is stored."""
    token = creds.get("response_token") or ""
    if not token:
        return None
    from .. import response
    return response.carry_out(db, lambda what, agent_id: act(base, token, what, agent_id))


def read_threats(base: str, token: str, since: datetime, path: str = "/threats") -> list[dict]:
    out: list[dict] = []
    cursor = None
    params: dict[str, Any] = {"createdAt__gt": since.strftime("%Y-%m-%dT%H:%M:%S.%fZ"), "limit": PAGE}
    if path == "/threats":
        params.update(sortBy="createdAt", sortOrder="asc")
    for _ in range(MAX_PAGES):
        doc = _get(base, token, path, {**params, **({"cursor": cursor} if cursor else {})})
        out += [x for x in doc.get("data") or [] if isinstance(x, dict)]
        cursor = (doc.get("pagination") or {}).get("nextCursor")
        if not cursor:
            break
    return out


def agent_details(a: dict) -> dict:
    """Protection state of one agent (kept for Endpoint Security findings). Pure function."""
    return {"machine_type": clean(a.get("machineType"), 16).lower() or None,
            "mitigation_mode": clean(a.get("mitigationMode"), 16).lower() or None,
            "operational_state": clean(a.get("operationalState"), 32).lower() or None,
            "pending_uninstall": bool(a.get("isPendingUninstall")), "uninstalled": bool(a.get("isUninstalled")),
            "infected": bool(a.get("infected")), "up_to_date": a.get("isUpToDate"),
            "network": clean(a.get("networkStatus"), 16).lower() or None,
            "decommissioned": bool(a.get("isDecommissioned")),
            "last_user": clean(a.get("lastLoggedInUserName"), 128) or None,
            "ips": sorted({clean(ip, 64) for n in (a.get("networkInterfaces") or []) if isinstance(n, dict)
                           for ip in (n.get("inet") or []) if ip and ":" not in str(ip)})[:8]}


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
                   "last_seen": _ts(a.get("lastActiveDate")) if a.get("lastActiveDate") else None, "updated_at": now,
                   "details": agent_details(a)}
            stmt = insert(Endpoint).values(row)
            changes = {k: stmt.excluded[k] for k in row if k not in ("source", "external_id")}
            db.execute(stmt.on_conflict_do_update(index_elements=["source", "external_id", "customer_id"],
                                                  set_=changes))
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


def _total(base: str, token: str, path: str, params: dict) -> int | None:
    doc = _get(base, token, path, {"limit": 1, **params})
    n = (doc.get("pagination") or {}).get("totalItems")
    return n if isinstance(n, int) else None


def reported(base: str, token: str, now: datetime | None = None) -> dict:
    """What the SentinelOne console itself reports (every status, resolved and mitigated included), so a quiet
    tenant is shown as quiet, not as missing data. STAR alerts are None when the token cannot read them."""
    now = now or datetime.now(UTC)
    iso = lambda d: (now - timedelta(days=d)).strftime("%Y-%m-%dT%H:%M:%S.000Z")   # noqa: E731
    out: dict[str, Any] = {"at": now.isoformat()}
    for key, params in (("threats_24h", {"createdAt__gt": iso(1)}), ("threats_30d", {"createdAt__gt": iso(30)}),
                        ("threats_365d", {"createdAt__gt": iso(365)}), ("threats_all", {}),
                        ("unresolved", {"resolved": "false"})):
        out[key] = _total(base, token, "/threats", params)
    try:
        out["star_30d"] = _total(base, token, "/cloud-detection/alerts", {"createdAt__gt": iso(30)})
    except (PermissionError, RuntimeError, ServiceError) as e:
        out["star_30d"], out["star_error"] = None, str(e)[:200]
    return out


def poll(db: Session, creds: dict) -> dict:
    base = base_url(db)
    token = creds.get("api_token") or ""
    if not token:
        raise PermissionError("API token missing")
    acted = respond(db, base, creds)     # first: an approved isolation must not wait for, or fail with, the reading
    prev = db.get(ConnectorStatus, NAME)
    pd = (prev.detail or {}) if prev else {}
    now = datetime.now(UTC)
    # Before this release the first run read only 24 hours: read the last 30 days once (duplicates are skipped).
    cur = (_ts(pd.get("cursor")) if pd.get("backfilled") else None) or now - BACKFILL
    try:
        threats = read_threats(base, token, cur)
    except ServiceError as e:
        raise RuntimeError(str(e)) from None
    rows = [r for r in (normalise(t) for t in threats) if r]
    stamps = [x for x in (_ts((t.get("threatInfo") or {}).get("createdAt") or t.get("createdAt")) for t in threats)
              if x]
    if stamps:
        cur = max(stamps)
    star_cur = (_ts(pd.get("star_cursor")) if pd.get("backfilled") else None) or now - BACKFILL
    star_error, stars = None, []
    try:
        stars = read_threats(base, token, star_cur, "/cloud-detection/alerts")
    except (PermissionError, RuntimeError, ServiceError) as e:
        star_error = str(e)[:200]          # the token's role may not include STAR alerts: threats still work
    rows += [r for r in (normalise_star(t) for t in stars) if r]
    star_stamps = [x for x in (_ts((t.get("alertInfo") or {}).get("createdAt")) for t in stars) if x]
    if star_stamps:
        star_cur = max(star_stamps)
    new = lan.store_alerts(db, list({r["external_id"]: r for r in rows}.values()))
    db.commit()
    detail: dict[str, Any] = {"new_alerts": new, "threats_read": len(threats), "star_read": len(stars),
                              "star_error": star_error, "cursor": cur.isoformat(), "star_cursor": star_cur.isoformat(),
                              "backfilled": True, "console": base, "reported": pd.get("reported"),
                              "response": acted}
    who = scope_of(db)
    if who not in _last_agents or time.monotonic() - _last_agents[who] >= AGENTS_EVERY:
        detail["agents"] = pull_agents(db, base, token)
        _last_agents[who] = time.monotonic()
    elif pd.get("agents") is not None:
        detail["agents"] = pd["agents"]
    if who not in _last_counts or time.monotonic() - _last_counts[who] >= COUNTS_EVERY:
        try:
            detail["reported"] = reported(base, token)
        except (PermissionError, RuntimeError, ServiceError) as e:
            detail["reported"] = {"error": str(e)[:200], "at": now.isoformat()}
        _last_counts[who] = time.monotonic()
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
        creds = read_kv(integrations.vault_path(db, NAME))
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
    msg = f"Connected to {host} read-only; {agents} agents, {recent} threats in the last 24 hours."
    if creds.get("response_token"):
        from .. import response
        try:    # reading with the second token proves it is accepted; nothing is changed by a test
            _get(base, creds["response_token"], "/agents", {"limit": 1, "countOnly": "true"})
            on = response.isolation_ready(db)[0]
            msg += (" Response token accepted: isolation by Cyber Sentinel is on." if on
                    else " Response token accepted; isolation by Cyber Sentinel is switched off.")
        except (ServiceError, PermissionError, RuntimeError) as e:
            msg += f" The response token was not accepted: {str(e)[:160]}"
    return True, msg[:480], {}


def verify() -> int:
    """Ask the console directly how many threats and STAR alerts it has (every status), next to what this server
    stored. Prints counts only, never the token."""
    from .. import integrations
    from ..db import _sessionmaker
    from ..models import Alert
    from ..vault import read_kv
    with _sessionmaker()() as db:
        base = base_url(db)
        token = read_kv(integrations.vault_path(db, NAME)).get("api_token") or ""
        r = reported(base, token)
        since = datetime.now(UTC) - timedelta(days=30)
        stored = db.execute(select(func.count()).select_from(Alert).where(Alert.source == NAME, Alert.ts >= since)
                            ).scalar_one()
    print(f"console: {urllib.parse.urlsplit(base).hostname}")
    for k in ("threats_24h", "threats_30d", "threats_365d", "threats_all", "unresolved", "star_30d"):
        print(f"{k}: {r.get(k) if r.get(k) is not None else 'not readable'}")
    if r.get("star_error"):
        print(f"star alerts: {r['star_error']}")
    print(f"stored on this server (30 days): {stored}")
    return 0


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    if "--verify" in argv:
        return verify()
    lan.loop(NAME, poll, connection_test, poll_seconds=60, ready=ready)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
