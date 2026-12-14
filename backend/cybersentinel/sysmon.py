"""Sysmon (Windows process monitoring) through Wazuh: coverage and the EP-14 finding. Read-only.

Sysmon is a free Microsoft Sysinternals service. On each Windows computer it records which program started which
(with the command line), which process opened the memory of LSASS (where Windows keeps passwords), files dropped in
the Startup folder and changes to the Run keys. The Wazuh agent forwards these events; the Cyber Sentinel ruleset
on the Wazuh server (deploy/sysmon/wazuh/cybersentinel_sysmon_rules.xml) turns the suspicious ones into alerts at
level 10 to 15 in the rule group `cybersentinel_sysmon`, and incidents.py opens one incident per computer for them
(EP-13). Rollout: docs/runbooks/sysmon-rollout.md.

Coverage, every 6 hours, for each Windows computer with a Wazuh agent seen in the last 7 days (Wazuh manager API and
indexer, the read-only accounts already used for alerts):
- the process inventory (syscollector): is Sysmon running?
- the agent's active log collection settings: does the agent read the Sysmon event log?
- the indexer: when was a Sysmon event from this agent last stored (detections, and a low-level heartbeat the
  ruleset stores when Sysmon starts or its configuration changes)?
Once Sysmon runs on at least one computer (the rollout has started), a Windows computer without it, or whose Wazuh
agent does not read its log, is a medium finding on Alerts (EP-14). Nothing is changed on any computer.
"""

import json
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .models import Endpoint, Setting

KEY = "sysmon_coverage"
EVERY = timedelta(hours=6)
IN_USE = timedelta(days=7)          # Wazuh agents not seen for a week are already an offline finding (EP-09)
EVENTS = timedelta(days=7)
GROUP = "cybersentinel_sysmon"      # rule group of the Cyber Sentinel detections on the Wazuh server
CHANNEL = "microsoft-windows-sysmon/operational"
PROCESSES = {"sysmon.exe", "sysmon64.exe", "sysmon64a.exe"}
MAX_AGENTS = 2000
STATES = {
    "ok": "Sysmon runs and Wazuh collects its log",
    "not_collected": "Sysmon runs, but the Wazuh agent does not read its log",
    "missing": "Sysmon is not running",
    "unknown": "Not checked yet, or the agent did not answer",
}


def is_windows(e: Endpoint) -> bool:
    return "windows" in (e.os or "").lower()


def _windows_agents(db: Session, now: datetime) -> list[Endpoint]:
    rows = db.execute(select(Endpoint).where(Endpoint.source == "wazuh").order_by(Endpoint.name)).scalars().all()
    return [e for e in rows if is_windows(e) and e.external_id != "000"
            and e.last_seen and now - e.last_seen <= IN_USE][:MAX_AGENTS]


def state(db: Session) -> dict:
    row = db.get(Setting, KEY)
    return dict(row.value) if row and isinstance(row.value, dict) else {}


def _save(db: Session, value: dict, now: datetime) -> None:
    stmt = insert(Setting).values(key=KEY, value=value, updated_at=now)
    db.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": value, "updated_at": now}))
    db.commit()


def due(db: Session, now: datetime) -> bool:
    at = state(db).get("checked_at")
    try:
        return not at or now - datetime.fromisoformat(at) >= EVERY
    except ValueError:
        return True


def save_error(db: Session, error: str, now: datetime) -> None:
    """A failed check keeps the last results and says why; it is tried again at the next pass."""
    value = state(db)
    value.update(checked_at=now.isoformat(), error=error[:300])
    _save(db, value, now)


def _get(api, token: str, path: str) -> tuple[int, Any]:
    return api.request("GET", path, {"Authorization": f"Bearer {token}"})


def running(api, token: str, agent_id: str) -> bool | None:
    """Sysmon in the agent's process inventory. None when the inventory is not available for this agent."""
    q = urllib.parse.urlencode({"search": "sysmon", "select": "name", "limit": 50})
    status, body = _get(api, token, f"/syscollector/{urllib.parse.quote(agent_id, safe='')}/processes?{q}")
    if status in (401, 403):
        raise PermissionError(f"the Wazuh API account may not read the process inventory (HTTP {status}); "
                              "it needs the readonly role")
    if status != 200 or not isinstance(body, dict):
        return None
    items = ((body.get("data") or {}).get("affected_items")) or []
    return any(str(i.get("name") or "").lower() in PROCESSES for i in items if isinstance(i, dict))


def collected(api, token: str, agent_id: str) -> bool | None:
    """Whether the agent's active log collection includes the Sysmon event log. None when the agent cannot answer
    (disconnected, or an agent version without this API)."""
    status, body = _get(api, token, f"/agents/{urllib.parse.quote(agent_id, safe='')}/config/logcollector/localfile")
    if status in (401, 403):
        return None
    if status != 200 or not isinstance(body, dict) or body.get("error"):
        return None
    return CHANNEL in json.dumps(body.get("data") or {}).lower()


def last_events(indexer, auth: str, now: datetime) -> dict[str, str]:
    """Agent id -> time of the newest Sysmon event stored by Wazuh in the last 7 days."""
    from .connectors.wazuh import daily_indices
    since = now - EVENTS
    index = urllib.parse.quote(daily_indices(since, now), safe="*,-.")
    query = {"size": 0, "query": {"bool": {"filter": [
        {"range": {"timestamp": {"gte": since.isoformat()}}},
        {"terms": {"rule.groups": ["sysmon", GROUP]}}]}},
        "aggs": {"agents": {"terms": {"field": "agent.id", "size": MAX_AGENTS},
                            "aggs": {"last": {"max": {"field": "timestamp"}}}}}}
    status, body = indexer.request("POST", f"/{index}/_search?ignore_unavailable=true", {"Authorization": auth}, query)
    if status in (401, 403):
        raise PermissionError(f"Wazuh indexer refused the read-only account ({status})")
    if status != 200:
        raise RuntimeError(f"Wazuh indexer answered {status}")
    out = {}
    for b in ((body.get("aggregations") or {}).get("agents") or {}).get("buckets") or []:
        last = (b.get("last") or {}).get("value_as_string")
        if b.get("key") is not None and last:
            out[str(b["key"])] = str(last)
    return out


def collect(db: Session, api, token: str, indexer, auth: str, now: datetime | None = None) -> int:
    """Check every Windows agent in use and store the result (core.settings, key sysmon_coverage). Commits."""
    now = now or datetime.now(UTC)
    agents = _windows_agents(db, now)
    errors: list[str] = []
    try:
        events = last_events(indexer, auth, now)
    except (PermissionError, RuntimeError, ValueError, OSError) as exc:
        events = {}
        errors.append(f"last events not readable: {exc}")
    out: dict[str, dict] = {}
    inventory = True
    for e in agents:
        r = c = None
        if inventory:
            try:
                r = running(api, token, e.external_id)
            except PermissionError as exc:
                inventory = False
                errors.append(str(exc))
            except (OSError, ValueError, RuntimeError, KeyError):
                r = None
        if r and e.status == "active":
            try:
                c = collected(api, token, e.external_id)
            except (OSError, ValueError, RuntimeError, KeyError):
                c = None
        out[e.external_id] = {"running": r, "collected": c, "last_event": events.get(e.external_id)}
    _save(db, {"checked_at": now.isoformat(), "error": "; ".join(errors)[:300] or None, "agents": out}, now)
    return len(agents)


def _classify(info: dict) -> str:
    if info.get("last_event"):
        return "ok"                         # an event got all the way to Wazuh: running and collected
    if info.get("running") is True:
        return "not_collected" if info.get("collected") is False else "ok" if info.get("collected") else "unknown"
    if info.get("running") is False:
        return "missing"
    return "unknown"


def coverage(db: Session, now: datetime | None = None) -> dict:
    """For the Endpoint Security page: each Windows computer with a Wazuh agent in use, and its Sysmon state."""
    now = now or datetime.now(UTC)
    st = state(db)
    known = st.get("agents") or {}
    rows = []
    for e in _windows_agents(db, now):
        info = known.get(e.external_id) or {}
        s = _classify(info)
        rows.append({"name": e.name, "ip": e.ip, "os": e.os, "state": s, "detail": STATES[s],
                     "running": info.get("running"), "collected": info.get("collected"),
                     "last_event": info.get("last_event")})
    counts = {k: sum(1 for r in rows if r["state"] == k) for k in STATES}
    return {"checked_at": st.get("checked_at"), "error": st.get("error"), "started": counts["ok"] > 0
            or counts["not_collected"] > 0, "counts": counts, "computers": rows}


def by_host(cov: dict) -> dict[str, str]:
    """Short host name -> Sysmon state (from coverage()), for the incident investigation."""
    return {(r["name"] or "").split(".")[0].lower(): r["state"] for r in cov["computers"]}


def findings(db: Session, now: datetime | None = None) -> list[dict]:
    """EP-14 for the Alerts page, once the rollout has started. Advice only."""
    cov = coverage(db, now)
    if not cov["started"]:
        return []
    out = []

    def add(names: list[str], title: str, steps: str) -> None:
        out.append({"code": "EP-14", "severity": "medium", "category": "Endpoint", "source": "Sysmon coverage",
                    "subject": f"{len(names)} computer(s)", "title": title + ": " + ", ".join(names[:15])
                    + (" …" if len(names) > 15 else ""), "steps": steps, "seen": None, "link": "/endpoints"})

    missing = [r["name"] for r in cov["computers"] if r["state"] == "missing"]
    if missing:
        add(missing, f"{len(missing)} Windows computer(s) without Sysmon",
            "Check that the computers get the Sysmon Group Policy or Intune app (docs/runbooks/sysmon-rollout.md); "
            "without Sysmon, which program did what on them is not recorded.")
    deaf = [r["name"] for r in cov["computers"] if r["state"] == "not_collected"]
    if deaf:
        add(deaf, f"{len(deaf)} computer(s) run Sysmon but Wazuh does not read its log",
            "Put these agents in the Wazuh agent group that reads Microsoft-Windows-Sysmon/Operational "
            "(docs/runbooks/sysmon-rollout.md, step 3).")
    return out
