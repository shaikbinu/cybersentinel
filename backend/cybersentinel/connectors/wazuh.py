"""Wazuh connector (container cs-wazuh, module 2). Read-only.

- Alerts: searched in the Wazuh indexer (wazuh-alerts-*) from the last checkpoint, normalised and stored in
  events.alerts. Only alerts at or above CS_WAZUH_MIN_LEVEL are kept; the full stream stays in Wazuh.
- Endpoints: the Wazuh manager API agent list, stored in assets.endpoints.
- Evidence: for a few incidents per pass, the events Wazuh stored about the same computers around the alert
  (evidence.py), from level 3, stored with the incident.

Wazuh uses self-signed certificates. The deploy step records the SHA-256 fingerprint of each service's
certificate in OpenBao next to the credentials, and every connection is refused unless the presented
certificate matches it (certificate pinning). The firewall lets only this container reach Wazuh, on
ports 9200 and 55000.

Alert content is untrusted: strings are cleaned and length-limited, and the raw document is stored as data.

Run:  python -m cybersentinel.connectors.wazuh            (loop)
      python -m cybersentinel.connectors.wazuh --once     (one alert and agent pass, for checks)
      python -m cybersentinel.connectors.wazuh --stats    (alerts per rule level in the last hour)
      python -m cybersentinel.connectors.wazuh --health   (exit 0 if a pass succeeded recently)
"""

import base64
import hashlib
import http.client
import json
import logging
import re
import ssl
import sys
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..config import get_settings
from ..feeds import clean
from ..models import Alert, ConnectorStatus, Endpoint
from ..vault import VaultError, read_kv

log = logging.getLogger("cybersentinel.connectors.wazuh")
NAME = "wazuh"
PAGE = 500
MAX_PAGES = 20            # per pass; the next pass continues from the checkpoint
MAX_RAW = 32 * 1024
MAX_BODY = 50 * 1024 * 1024


class PinError(RuntimeError):
    pass


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


class NotJson(ValueError):
    """The service answered something that is not JSON (a web page, a login form, an empty body)."""

    def __init__(self, status: int, content_type: str, location: str, raw: bytes):
        self.status, self.content_type, self.location = status, content_type, location
        text = raw[:4096].decode("utf-8", "replace")
        m = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
        self.title = " ".join(m.group(1).split())[:80] if m else ""
        self.html = "html" in content_type.lower() or text.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
        self.snippet = " ".join(re.sub(r"<[^>]+>", " ", text).split())[:120]
        bits = [f"HTTP {status}", content_type or "no content type"]
        if location:
            bits.append(f"redirect to {location[:120]}")
        if self.title:
            bits.append(f'page title "{self.title}"')
        super().__init__(f"answer is not JSON ({', '.join(bits)}): {self.snippet or 'empty body'}")


class PinnedClient:
    """HTTPS to one Wazuh service, accepted only if its certificate matches the pinned SHA-256 fingerprint."""

    def __init__(self, base_url: str, pin: str, timeout: float = 30):
        u = urllib.parse.urlsplit(base_url)
        self.host, self.port = u.hostname or "", u.port or 443
        self.pin = pin.replace(":", "").lower()
        self.timeout = timeout
        self.ctx = ssl.create_default_context()
        self.ctx.check_hostname = False
        self.ctx.verify_mode = ssl.CERT_NONE   # trust comes from the pin below, checked before any data is sent

    def request(self, method: str, path: str, headers: dict[str, str], body: Any = None) -> tuple[int, Any]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
        try:
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True) if conn.sock else None
            if not der or fingerprint(der) != self.pin:
                raise PinError(f"certificate of {self.host}:{self.port} does not match the pinned fingerprint")
            data = json.dumps(body).encode() if body is not None else None
            hdrs = {"Accept": "application/json", **headers}
            if data is not None:
                hdrs["Content-Type"] = "application/json"
            conn.request(method, path, body=data, headers=hdrs)
            r = conn.getresponse()
            raw = r.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise ValueError("response too large")
            if not raw.strip():
                return r.status, None
            try:
                return r.status, json.loads(raw)
            except ValueError:
                raise NotJson(r.status, r.getheader("Content-Type") or "", r.getheader("Location") or "", raw) from None
        finally:
            conn.close()


def _basic(user: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()


def severity_for(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def _ts(value: Any) -> datetime:
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _strs(value: Any, limit: int = 20, size: int = 64) -> list[str]:
    if not isinstance(value, list):
        value = [value] if value else []
    return [clean(v, size) for v in value[:limit] if v]


def normalise(hit: dict) -> dict | None:
    src = hit.get("_source") or {}
    rule = src.get("rule") or {}
    try:
        level = int(rule.get("level", 0))
        ts = _ts(src.get("timestamp") or src.get("@timestamp"))
    except (TypeError, ValueError):
        return None
    agent = src.get("agent") or {}
    data = src.get("data") or {}
    mitre = rule.get("mitre") or {}
    raw = json.dumps(src, default=str)
    if len(raw) > MAX_RAW:
        src = {k: src.get(k) for k in ("timestamp", "rule", "agent", "location", "decoder", "full_log") if k in src}
        if isinstance(src.get("full_log"), str):
            src["full_log"] = src["full_log"][:8000]
    groups = _strs(rule.get("groups"))
    if SWITCH_GROUP in groups:
        # Syslog from a switch arrives through the Wazuh server itself: name the alert after the switch, not the server
        from ..switches import device_name
        loc = str(src.get("location") or "").split("->")[-1].strip()
        name = device_name(src.get("full_log"), loc)
        if name:
            agent = {"name": name, "ip": loc if re.fullmatch(r"[0-9.]{7,15}", loc) else None}
    return {
        "source": NAME,
        "external_id": clean(f"{hit.get('_index', '')}/{hit.get('_id', '')}", 200),
        "ts": ts,
        "severity": severity_for(level),
        "level": max(0, min(level, 16)),
        "rule_id": clean(rule.get("id"), 32) or "unknown",
        "rule_description": clean(rule.get("description"), 300) or "Wazuh alert",
        "rule_groups": groups,
        "mitre_ids": _strs(mitre.get("id")),
        "mitre_tactics": _strs(mitre.get("tactic")),
        "agent_id": clean(agent.get("id"), 32) or None,
        "agent_name": clean(agent.get("name"), 128) or None,
        "agent_ip": clean(agent.get("ip"), 64) or None,
        "src_ip": clean(data.get("srcip") or data.get("src_ip"), 64) or None,
        "location": clean(src.get("location"), 300) or None,
        "raw": src,
    }


def daily_indices(since: datetime, now: datetime | None = None) -> str:
    """Wazuh writes one index per day (wazuh-alerts-4.x-YYYY.MM.DD). Searching only the days in the window
    avoids touching every shard of a large history."""
    s = get_settings()
    if "{date}" not in s.wazuh_alert_index:
        return s.wazuh_alert_index
    now = now or datetime.now(UTC)
    day, names = since.date(), []
    while day <= now.date():
        names.append(s.wazuh_alert_index.replace("{date}", day.strftime("%Y.%m.%d")))
        day += timedelta(days=1)
    return ",".join(names[-8:])


SWITCH_GROUP = "cybersentinel_switch"     # switches.GROUP (deploy/switches/wazuh/cybersentinel_switch_rules.xml)
SWITCH_MIN_LEVEL = 3
VEEAM_GROUP = "cybersentinel_veeam"       # backup.GROUP (deploy/backup/wazuh/cybersentinel_veeam_rules.xml)
RECORD_GROUPS = (SWITCH_GROUP, VEEAM_GROUP)


def alert_query(since: datetime, min_level: int, offset: int = 0) -> dict:
    return {
        "size": PAGE,
        "from": offset,
        "sort": [{"timestamp": {"order": "asc"}}],
        # Everything from the chosen level, plus the switch and Veeam events of the Cyber Sentinel rulesets from
        # level 3 (logins, commands, ports; backup job results): records for their pages, kept at low severity.
        "query": {"bool": {
            "filter": [{"range": {"timestamp": {"gte": since.isoformat()}}}],
            "should": [
                {"range": {"rule.level": {"gte": min_level}}},
                {"bool": {"filter": [{"terms": {"rule.groups": list(RECORD_GROUPS)}},
                                     {"range": {"rule.level": {"gte": SWITCH_MIN_LEVEL}}}]}},
            ],
            "minimum_should_match": 1,
        }},
    }


def _checkpoint(db: Session, backfill: timedelta) -> datetime:
    last = db.execute(select(func.max(Alert.ts)).where(Alert.source == NAME)).scalar_one_or_none()
    return last or datetime.now(UTC) - backfill


def store_alerts(db: Session, rows: list[dict]) -> int:
    new = 0
    for i in range(0, len(rows), PAGE):         # PostgreSQL takes at most 65,535 values in one statement
        res = db.execute(insert(Alert).values(rows[i:i + PAGE])
                         .on_conflict_do_nothing(index_elements=["source", "external_id", "customer_id"])
                         .returning(Alert.id))
        new += len(res.all())
    return new


def min_level(db: Session) -> int:
    """Lowest Wazuh level copied: the Integrations page setting, else CS_WAZUH_MIN_LEVEL."""
    from .. import integrations
    return int(integrations.settings(db, NAME).get("min_level") or get_settings().wazuh_min_level)


def target(db: Session) -> tuple[str, str] | None:
    """This customer's Wazuh as (indexer URL, manager API URL): the address on its Integrations card or, for the
    first customer, the server fixed at deployment. None: this customer has no Wazuh server of its own set up."""
    from .. import integrations
    address = str(integrations.settings(db, NAME).get("address") or "").strip()
    if address:
        return f"https://{address}:9200", f"https://{address}:55000"
    if integrations.vault_path(db, NAME) == f"connectors/{NAME}":   # the first customer, or no customer at all
        s = get_settings()
        return s.wazuh_indexer_url, s.wazuh_api_url
    return None


def _here() -> tuple[str, str, str]:
    """(indexer URL, manager API URL, place of the credentials in OpenBao) for the customer this pass works for."""
    from .. import integrations
    from ..db import _sessionmaker
    with _sessionmaker()() as db:
        urls = target(db)
        if urls is None:
            raise VaultError("no Wazuh server address is set for this client")
        return urls[0], urls[1], integrations.vault_path(db, NAME)


def _waiting_for_firewall() -> str:
    """The address on the card while the server firewall does not allow it yet ("" otherwise)."""
    from .. import integrations
    from ..db import _sessionmaker
    with _sessionmaker()() as db:
        r = integrations.Integration.find(db, NAME)
        st = (r.settings or {}) if r else {}
        address = str(st.get("address") or "").strip()
        return address if address and address not in (st.get("firewall_ips") or []) else ""


def record_applied(db: Session, ips: list[str]) -> bool:
    """The host helper (cs-firewall-sync) allows these Wazuh addresses now: note on this customer's card whether its
    own address is among them."""
    from .. import audit, integrations
    r = integrations.Integration.find(db, NAME)
    address = str(((r.settings or {}) if r else {}).get("address") or "").strip()
    if r is None or not address:
        return False
    mine = [address] if address in ips else []
    st = dict(r.settings or {})
    if list(st.get("firewall_ips") or []) == mine:
        return False
    st["firewall_ips"], st["firewall_at"] = mine, datetime.now(UTC).isoformat()
    r.settings = st
    audit.record(db, "firewall.wazuh_applied", actor="cs-firewall-sync", object_type="integration", object_id=NAME,
                 details={"addresses": ", ".join(mine), "ports": [9200, 55000], "protocol": "tcp"})
    db.commit()
    return True


def presented_fingerprint(url: str, timeout: float = 10) -> str:
    u = urllib.parse.urlsplit(url)
    ctx = ssl.create_default_context()
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # only read the certificate, send nothing
    conn = http.client.HTTPSConnection(u.hostname or "", u.port or 443, timeout=timeout, context=ctx)
    try:
        conn.connect()
        return fingerprint(conn.sock.getpeercert(binary_form=True))
    finally:
        conn.close()


def connection_test() -> tuple[bool, str, dict]:
    """Test from the connector: certificates (pinned vs presented), indexer and API accounts. Nothing is stored."""
    try:
        indexer_url, api_url, path = _here()
    except VaultError:
        return False, "Enter the Wazuh server address first", {}
    blocked = _waiting_for_firewall()
    if blocked:
        return False, (f"The firewall is being updated for {blocked} (within a minute of saving). Test again shortly; "
                       "if this stays, check that cs-firewall-sync runs on the server"), {}
    try:
        presented = {"indexer_fingerprint": presented_fingerprint(indexer_url),
                     "api_fingerprint": presented_fingerprint(api_url)}
    except OSError as e:
        return False, f"Wazuh not reachable: {e}", {}
    try:
        c = read_kv(path)
    except VaultError as e:
        return False, str(e), {"presented": presented}
    pinned = {k: (c.get(k) or "").replace(":", "").lower() for k in presented}
    mismatch = [k for k in presented if pinned[k] != presented[k]]
    extra = {"presented": presented, "pinned_match": not mismatch}
    if mismatch:
        what = " and ".join("indexer" if k.startswith("indexer") else "API" for k in mismatch)
        return False, (f"The {what} certificate differs from the trusted one. Compare the fingerprint shown with the "
                       "Wazuh server, then trust it."), extra
    missing = [k for k in ("indexer_user", "indexer_password", "api_user", "api_password") if not c.get(k)]
    if missing:
        return False, "Credentials missing: " + ", ".join(missing), extra
    try:
        idx = PinnedClient(indexer_url, presented["indexer_fingerprint"], timeout=15)
        today = daily_indices(datetime.now(UTC))
        status, body = idx.request("GET", f"/{urllib.parse.quote(today, safe='*,-.')}/_count?ignore_unavailable=true",
                                   {"Authorization": _basic(c["indexer_user"], c["indexer_password"])})
        if status != 200:
            return False, f"Indexer refused {c['indexer_user']} (HTTP {status})", extra
        api = PinnedClient(api_url, presented["api_fingerprint"], timeout=15)
        status, _ = api.request("POST", "/security/user/authenticate",
                                {"Authorization": _basic(c["api_user"], c["api_password"])})
        if status != 200:
            return False, f"Manager API refused {c['api_user']} (HTTP {status})", extra
    except (OSError, ValueError, PinError) as e:
        return False, f"{type(e).__name__}: {e}", extra
    return True, f"Both accounts accepted; {body.get('count', 0)} alerts in today's index so far", extra


def _control(state: dict) -> bool:
    """Answer a pending connection test, notice new credentials, and return whether collection is switched on."""
    from .. import integrations
    from ..db import _sessionmaker
    with _sessionmaker()() as db:
        r = integrations.take_test(db, NAME)
        if r is not None:
            ok, msg, extra = connection_test()
            integrations.report_test(db, r, ok, msg, **extra)
            log.info("wazuh: connection test %s: %s", "passed" if ok else "failed", msg)
        row = db.get(integrations.Integration, NAME)
        version = row.secret_updated_at if row else None
        if version != state.get("secret_version"):
            state["secret_version"], state["creds"] = version, None   # re-read from OpenBao
        on = integrations.enabled(db, NAME)
        if not on and not state.get("off"):
            stmt = insert(ConnectorStatus).values(name=NAME, detail={"disabled": True})
            db.execute(stmt.on_conflict_do_update(index_elements=["name", "customer_id"],
                                                  set_={"detail": {"disabled": True}}))
            db.commit()
        state["off"] = not on
        return on


def pull_alerts(db: Session, client: PinnedClient, auth: str) -> int:
    s = get_settings()
    since = _checkpoint(db, timedelta(hours=s.wazuh_backfill_hours))
    new, offset = 0, 0
    for _ in range(MAX_PAGES):
        index = urllib.parse.quote(daily_indices(since), safe="*,-.")
        status, body = client.request("POST", f"/{index}/_search?ignore_unavailable=true", {"Authorization": auth},
                                      alert_query(since, min_level(db), offset))
        if status in (401, 403):
            raise PermissionError(f"Wazuh indexer refused the read-only account ({status})")
        if status != 200:
            raise RuntimeError(f"Wazuh indexer answered {status}")
        hits = (body.get("hits") or {}).get("hits") or []
        rows = [r for r in (normalise(h) for h in hits) if r]
        new += store_alerts(db, rows)
        db.commit()
        if len(hits) < PAGE:
            break
        last = max(r["ts"] for r in rows) if rows else since
        if last > since:
            since, offset = last, 0     # move the window; duplicates at the boundary are ignored
        elif offset + 2 * PAGE <= 10000:
            offset += PAGE              # a full page with one timestamp: page within it
        else:
            since, offset = since + timedelta(milliseconds=1), 0   # >10,000 alerts in one millisecond: skip on
            log.warning("wazuh: more than 10,000 alerts share one timestamp; skipped ahead")
    return new


def newest_alert(client: PinnedClient, auth: str, now: datetime | None = None) -> datetime | None:
    """Time of the newest alert at any level in yesterday's and today's index, or None if there is none.

    Wazuh writes alerts every few seconds, so a gap here while the connector itself runs means Wazuh stopped
    storing them (indexer shard limit reached, disk full, Filebeat down) and is blind in its own dashboard too."""
    now = now or datetime.now(UTC)
    index = urllib.parse.quote(daily_indices(now - timedelta(days=1), now), safe="*,-.")
    status, body = client.request("POST", f"/{index}/_search?ignore_unavailable=true", {"Authorization": auth},
                                  {"size": 0, "query": {"range": {"timestamp": {"lte": now.isoformat()}}},
                                   "aggs": {"newest": {"max": {"field": "timestamp"}}}})
    if status != 200:
        raise RuntimeError(f"Wazuh indexer answered {status}")
    value = (((body or {}).get("aggregations") or {}).get("newest") or {}).get("value")
    return datetime.fromtimestamp(value / 1000, UTC) if value is not None else None


def api_token(client: PinnedClient, user: str, password: str) -> str:
    status, body = client.request("POST", "/security/user/authenticate", {"Authorization": _basic(user, password)})
    if status != 200:
        raise PermissionError(f"Wazuh API refused the read-only account ({status})")
    return body["data"]["token"]


def pull_agents(db: Session, client: PinnedClient, user: str, password: str) -> int:
    token = api_token(client, user, password)
    now = datetime.now(UTC)
    count, offset = 0, 0
    while True:
        q = urllib.parse.urlencode({"limit": 500, "offset": offset,
                                    "select": "id,name,ip,status,os.name,os.version,version,group,lastKeepAlive"})
        status, body = client.request("GET", f"/agents?{q}", {"Authorization": f"Bearer {token}"})
        if status != 200:
            raise RuntimeError(f"Wazuh API answered {status} for the agent list")
        items = body["data"]["affected_items"]
        for a in items:
            os_ = a.get("os") or {}
            try:
                seen = _ts(a["lastKeepAlive"]) if a.get("lastKeepAlive") else None
            except ValueError:
                seen = None
            row = {"source": NAME, "external_id": clean(a.get("id"), 32), "name": clean(a.get("name"), 128) or "?",
                   "ip": clean(a.get("ip"), 64) or None,
                   "os": clean(f"{os_.get('name', '')} {os_.get('version', '')}", 128) or None,
                   "status": clean(a.get("status"), 32) or "unknown", "version": clean(a.get("version"), 64) or None,
                   "groups": _strs(a.get("group")), "last_seen": seen, "updated_at": now}
            stmt = insert(Endpoint).values(row)
            changes = {k: stmt.excluded[k] for k in row if k not in ("source", "external_id")}
            db.execute(stmt.on_conflict_do_update(index_elements=["source", "external_id", "customer_id"],
                                                  set_=changes))
            count += 1
        offset += len(items)
        if not items or offset >= body["data"].get("total_affected_items", 0):
            break
    # Agents removed from Wazuh disappear here too
    db.execute(delete(Endpoint).where(Endpoint.source == NAME, Endpoint.updated_at < now))
    db.commit()
    return count


def set_status(db: Session, *, error: str | None = None, detail: dict | None = None) -> None:
    now = datetime.now(UTC)
    values: dict[str, Any] = {"name": NAME, "last_attempt": now}
    if error is None:
        values.update(last_success=now, last_error=None, detail=detail or {})
    else:
        values["last_error"] = error[:500]
    stmt = insert(ConnectorStatus).values(**values)
    db.execute(stmt.on_conflict_do_update(index_elements=["name", "customer_id"],
                                          set_={k: v for k, v in values.items() if k != "name"}))
    db.commit()


def prune(db: Session) -> None:
    keep = datetime.now(UTC) - timedelta(days=get_settings().alert_retention_days)
    db.execute(delete(Alert).where(Alert.ts < keep))
    db.commit()


def _vulns(db: Session, indexer: PinnedClient, auth: str) -> None:
    """Vulnerability detector state, every few hours. A missing index permission is reported on the Vulnerabilities
    page and never stops the alert feed."""
    from .. import vulns
    from ..feeds import _status
    if not vulns.due(db):
        return
    try:
        n = vulns.replace(db, "wazuh", vulns.read_wazuh(indexer, auth))
        log.info("wazuh: %d vulnerable packages read", n)
    except (PermissionError, RuntimeError, ValueError, OSError) as exc:
        db.rollback()
        _status(db, vulns.SOURCE, success=False, error=str(exc))
        db.commit()
        log.warning("wazuh vulnerabilities: %s", exc)


def _evidence(db: Session, indexer: PinnedClient, auth: str) -> None:
    """Evidence packs (evidence.py): the events around the incidents that are due, a few per pass, read-only. A
    failure is reported on the incident and never stops the alert feed."""
    from .. import evidence
    try:
        n = evidence.collect_due(db, indexer, auth)
        if n:
            log.info("wazuh: events around %d incident(s) collected", n)
    except Exception as exc:  # noqa: BLE001 (never stop the alert feed)
        db.rollback()
        log.warning("wazuh evidence: %s", exc)


def _sysmon(db: Session, indexer: PinnedClient, auth: str, api: PinnedClient, creds: dict) -> None:
    """Sysmon coverage, every 6 hours (sysmon.py). A failure is shown on the Endpoint Security page and never stops
    the alert feed."""
    from .. import sysmon
    now = datetime.now(UTC)
    if not sysmon.due(db, now):
        return
    try:
        token = api_token(api, creds["api_user"], creds["api_password"])
        n = sysmon.collect(db, api, token, indexer, auth, now)
        log.info("wazuh: Sysmon coverage checked on %d Windows agent(s)", n)
    except (PermissionError, PinError, RuntimeError, ValueError, OSError, KeyError) as exc:
        db.rollback()
        sysmon.save_error(db, f"{type(exc).__name__}: {exc}", now)
        log.warning("wazuh sysmon coverage: %s", exc)


def run_once(creds: dict, agents: bool = True) -> dict:
    from ..db import _sessionmaker
    indexer_url, api_url, _ = _here()
    db = _sessionmaker()()
    try:
        indexer = PinnedClient(indexer_url, creds["indexer_fingerprint"])
        new = pull_alerts(db, indexer, _basic(creds["indexer_user"], creds["indexer_password"]))
        detail: dict[str, Any] = {"new_alerts": new}
        try:   # for platform health: are alerts still being stored? A failure here never stops the feed
            newest = newest_alert(indexer, _basic(creds["indexer_user"], creds["indexer_password"]))
            detail["newest_alert"] = newest.isoformat() if newest else None
        except (RuntimeError, ValueError, OSError) as exc:
            log.warning("wazuh newest alert: %s", exc)
        _vulns(db, indexer, _basic(creds["indexer_user"], creds["indexer_password"]))
        _evidence(db, indexer, _basic(creds["indexer_user"], creds["indexer_password"]))
        if agents:
            api = PinnedClient(api_url, creds["api_fingerprint"])
            detail["agents"] = pull_agents(db, api, creds["api_user"], creds["api_password"])
            _sysmon(db, indexer, _basic(creds["indexer_user"], creds["indexer_password"]), api, creds)
        set_status(db, detail=detail)
    except Exception as exc:
        db.rollback()
        set_status(db, error=f"{type(exc).__name__}: {exc}")
        db.close()
        raise
    try:
        # Incident creation runs when new alerts arrived; a failure here must not mark the connector as down.
        from .. import incidents
        if new:
            detail["incidents"] = incidents.run(db)
            err = "; ".join(str(detail["incidents"][k]) for k in ("verdict_error", "scoring_error")
                            if detail["incidents"].get(k))
            if err:
                detail["correlation_error"] = err
                set_status(db, detail=detail)
    except Exception as exc:  # noqa: BLE001
        db.rollback()
        log.warning("incident run failed: %s", exc)
        detail["correlation_error"] = f"incidents: {type(exc).__name__}: {str(exc)[:200]}"
        try:
            set_status(db, detail=detail)
        except Exception as exc2:  # noqa: BLE001 (the database itself is down: the feed reports that next pass)
            db.rollback()
            log.warning("status not written: %s", exc2)
    finally:
        db.close()
    return detail


def healthy() -> bool:
    from .. import integrations
    from ..db import _sessionmaker
    db = _sessionmaker()()
    try:
        if not integrations.enabled(db, NAME):
            return True   # switched off on purpose
        status = ConnectorStatus.find(db, NAME)   # the first customer's: the Wazuh this deployment was built around
        last = status.last_success if status else None
    finally:
        db.close()
    return last is not None and datetime.now(UTC) - last < timedelta(minutes=15)


def _note_deployed(creds: dict) -> None:
    """Credentials written by deploy step 31 show as "set at deployment" on the Integrations page (names only)."""
    from .. import integrations
    from ..db import _sessionmaker
    with _sessionmaker()() as db:
        integrations.note_stored_fields(db, NAME, [k for k in creds if creds.get(k)])


def _creds() -> dict:
    path = _here()[2]
    c = read_kv(path)
    missing = [k for k in ("indexer_user", "indexer_password", "indexer_fingerprint",
                           "api_user", "api_password", "api_fingerprint") if not c.get(k)]
    if missing:
        raise VaultError(f"kv/{path} is missing {', '.join(missing)}")
    return c


def stats(creds: dict) -> dict:
    """Alert counts per rule level in the last hour (read-only), to choose CS_WAZUH_MIN_LEVEL."""
    s = get_settings()
    since = datetime.now(UTC) - timedelta(hours=1)
    client = PinnedClient(s.wazuh_indexer_url, creds["indexer_fingerprint"])
    index = urllib.parse.quote(daily_indices(since), safe="*,-.")
    status, body = client.request(
        "POST", f"/{index}/_search?ignore_unavailable=true",
        {"Authorization": _basic(creds["indexer_user"], creds["indexer_password"])},
        {"size": 0, "query": {"range": {"timestamp": {"gte": since.isoformat()}}},
         "aggs": {"levels": {"terms": {"field": "rule.level", "size": 20, "order": {"_key": "asc"}}}}})
    if status != 200:
        raise RuntimeError(f"Wazuh indexer answered {status}")
    return {str(b["key"]): b["doc_count"] for b in body["aggregations"]["levels"]["buckets"]}


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if healthy() else 1
    s = get_settings()
    if "--stats" in argv:
        per_level = stats(_creds())
        print("Wazuh alerts in the last hour by rule level:")
        for lvl, n in per_level.items():
            mark = "  <- kept" if int(lvl) >= s.wazuh_min_level else ""
            print(f"  level {lvl:>2}: {n:>9}{mark}")
        return 0
    if "--once" in argv:
        try:
            print(json.dumps(run_once(_creds())))
            return 0
        except Exception as exc:  # noqa: BLE001 (printed for the operator)
            print(f"failed: {type(exc).__name__}: {exc}")
            return 1
    from .. import integrations
    from ..db import _sessionmaker, customer_scope
    states: dict[int, dict] = {}
    while True:
        try:
            with _sessionmaker()() as db:
                customers = integrations.customer_ids(db)
        except Exception as exc:  # noqa: BLE001 (database restart and the like)
            log.warning("wazuh: %s", exc)
            customers = []
        for cid in customers:
            with customer_scope(cid):
                turn(states.setdefault(cid, {"creds": None}))
        integrations_wait(s.wazuh_poll_seconds)


def turn(state: dict) -> None:
    """One customer's turn, inside its scope: its own Wazuh server, credentials, switch and schedule. A customer
    without a Wazuh server of its own is passed over. Never raises: one customer's failure must not stop the others."""
    from ..db import _sessionmaker
    s = get_settings()
    try:
        with _sessionmaker()() as db:
            if target(db) is None:
                return
        if not _control(state):
            return   # switched off on the Integrations page: no collection, data kept
        if time.monotonic() < state.get("wait_until", 0.0):
            return
        if state["creds"] is None:
            state["creds"] = _creds()   # kept in memory only; re-read after a failure or a credential change
            _note_deployed(state["creds"])
        due = time.monotonic() - state.get("last_agents", 0.0) >= s.wazuh_agents_minutes * 60
        detail = run_once(state["creds"], agents=due)
        if due:
            state["last_agents"] = time.monotonic()
        if time.monotonic() - state.get("last_prune", 0.0) > 86400:
            with _sessionmaker()() as db:
                prune(db)
            state["last_prune"] = time.monotonic()
        if detail.get("new_alerts"):
            log.info("wazuh: %s", detail)
    except (PermissionError, VaultError, PinError) as exc:
        log.warning("wazuh: %s", exc)
        state["creds"] = None
        state["wait_until"] = time.monotonic() + 60
        if not isinstance(exc, VaultError):
            try:
                with_status(f"{type(exc).__name__}: {exc}")
            except Exception as again:  # noqa: BLE001
                log.warning("wazuh: %s", again)
    except Exception as exc:  # noqa: BLE001 (keep the connector running; status shows the error)
        log.warning("wazuh pass failed: %s", exc)

def integrations_wait(seconds: float) -> None:
    from .. import integrations
    integrations.wait(seconds, (NAME,))


def with_status(error: str) -> None:
    from ..db import _sessionmaker
    with _sessionmaker()() as db:
        set_status(db, error=error)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
