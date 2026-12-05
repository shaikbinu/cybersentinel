"""FortiGate connector (container cs-fortigate, module 8). Read-only: GET requests with a REST API token whose
administrator profile has read access only.

Every minute it reads the FortiGate's own logs through the REST API (log source chosen on the Integrations page:
disk, memory or the FortiAnalyzer the FortiGate sends to) and keeps the security-relevant entries as alerts:

- IPS and anomaly (DoS) detections at or above the chosen severity
- antivirus detections
- blocked visits to malicious, phishing or spam sites (web filter)
- failed SSL VPN, administrator and firewall-authentication logins (they feed the brute-force rules)

Everything else (traffic logs, allowed web visits, routine events) stays on the FortiGate. Device status (model,
firmware, serial) is shown on the Integrations page. Nothing is ever changed on the FortiGate.

Run:  python -m cybersentinel.connectors.fortigate            (loop)
      python -m cybersentinel.connectors.fortigate --health   (exit 0 if the loop is alive)
"""

import json
import logging
import sys
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy.orm import Session

from ..feeds import clean
from ..models import ConnectorStatus
from . import lan
from .wazuh import PinError, PinnedClient

log = logging.getLogger("cybersentinel.connectors.fortigate")
NAME = "fortigate"
ROWS = 500
MAX_PAGES = 10            # per log type and pass
MAX_RAW = 16 * 1024
BACKFILL = timedelta(hours=1)

# (type, subtype) read every pass
LOG_TYPES = (("utm", "ips"), ("utm", "anomaly"), ("utm", "virus"), ("utm", "webfilter"),
             ("event", "vpn"), ("event", "system"), ("event", "user"))
BLOCKED = {"dropped", "blocked", "reset", "reset_client", "reset_server", "drop_session", "clear_session",
           "block", "deny", "quarantined", "pass_session_blocked"}
MALICIOUS_WEB = {"malicious websites", "phishing", "spam urls"}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def _ms(entry: dict) -> int | None:
    """Event time in milliseconds: eventtime (s, ms, us or ns), else _metadata.timestamp, else date + time + tz."""
    v = entry.get("eventtime")
    try:
        n = int(v)
        while n > 10**13:
            n //= 1000
        return n * 1000 if n < 10**11 else n
    except (TypeError, ValueError):
        pass
    meta = entry.get("_metadata") or {}
    if isinstance(meta, dict) and str(meta.get("timestamp", "")).isdigit():
        return int(meta["timestamp"])
    if entry.get("date") and entry.get("time"):
        tz = str(entry.get("tz") or "+0000").replace('"', "")
        try:
            dt = datetime.strptime(f"{entry['date']} {entry['time']} {tz}", "%Y-%m-%d %H:%M:%S %z")
            return int(dt.timestamp() * 1000)
        except ValueError:
            return None
    return None


def _raw(entry: dict) -> dict:
    raw = {k: v for k, v in entry.items() if not k.startswith("_")}
    if len(json.dumps(raw, default=str)) > MAX_RAW:
        raw = {k: (v[:500] if isinstance(v, str) else v) for k, v in list(raw.items())[:80]}
    return raw


def classify(kind: str, e: dict, min_ips: str = "high") -> tuple[int, str, str, list[str]] | None:
    """(level, rule id, description, groups) for a log entry worth an alert, else None. Pure function."""
    action = str(e.get("action") or "").lower()
    blocked = action in BLOCKED
    if kind in ("utm/ips", "utm/anomaly"):
        sev = str(e.get("severity") or e.get("crlevel") or "").lower()
        if sev not in SEVERITY_ORDER or SEVERITY_ORDER.index(sev) > SEVERITY_ORDER.index(min_ips):
            return None
        level = {"critical": (12, 10), "high": (10, 8), "medium": (7, 6), "low": (5, 4), "info": (3, 3)}[sev][blocked]
        what = "IPS" if kind == "utm/ips" else "Anomaly"
        rid = f"fgt-{'ips' if kind == 'utm/ips' else 'dos'}-{e.get('attackid') or clean(e.get('attack'), 20)}"
        return level, rid, f"{what}: {clean(e.get('attack'), 200) or 'detection'} ({action or 'detected'})", \
            ["fortigate", "ips" if kind == "utm/ips" else "dos", sev]
    if kind == "utm/virus":
        name = clean(e.get("virus"), 160) or clean(e.get("msg"), 160) or "malware"
        return (10 if blocked else 12), f"fgt-av-{e.get('virusid') or 'x'}", \
            f"Malware: {name} ({action or 'detected'})", ["fortigate", "malware"]
    if kind == "utm/webfilter":
        cat = str(e.get("catdesc") or "").lower()
        if not blocked or cat not in MALICIOUS_WEB:
            return None
        return 8, f"fgt-web-{e.get('cat') or cat[:12]}", \
            f"Blocked {clean(e.get('catdesc'), 40)} site: {clean(e.get('hostname') or e.get('url'), 200)}", \
            ["fortigate", "web", "malicious_site"]
    if kind == "event/vpn":
        if action != "ssl-login-fail":
            return None
        return 5, "fgt-vpn-login-fail", f"SSL VPN login failed for {clean(e.get('user'), 64) or 'unknown user'}", \
            ["fortigate", "vpn", "authentication_failed"]
    if kind == "event/system":
        desc = str(e.get("logdesc") or "").lower()
        if desc == "admin login disabled":
            return 10, "fgt-admin-locked", f"FortiGate administrator locked out: {clean(e.get('user'), 64)}", \
                ["fortigate", "admin", "authentication_failures"]
        if desc != "admin login failed":
            return None
        return 7, "fgt-admin-login-fail", f"FortiGate administrator login failed for {clean(e.get('user'), 64)}", \
            ["fortigate", "admin", "authentication_failed"]
    if kind == "event/user":
        status = str(e.get("status") or "").lower()
        if status not in ("failure", "failed") or "auth" not in action:
            return None
        return 5, "fgt-auth-fail", f"Firewall authentication failed for {clean(e.get('user'), 64) or 'unknown user'}", \
            ["fortigate", "authentication_failed"]
    return None


def normalise(kind: str, e: dict, device: str, min_ips: str = "high") -> dict | None:
    c = classify(kind, e, min_ips)
    ms = _ms(e)
    if c is None or ms is None:
        return None
    level, rule_id, desc, groups = c
    src = e.get("remip") if kind == "event/vpn" else e.get("srcip")
    dst = e.get("dstip")
    port = e.get("dstport")
    where = f"{src or '?'} -> {dst}{':' + str(port) if port else ''}" if dst else None
    return {
        "source": NAME,
        "external_id": lan.external_id(kind, e.get("logid"), e.get("eventtime") or ms, e.get("sessionid"), src,
                                       e.get("attackid") or e.get("user")),
        "ts": datetime.fromtimestamp(ms / 1000, UTC),
        "severity": "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 5 else "low",
        "level": level,
        "rule_id": clean(rule_id, 32),
        "rule_description": clean(desc, 300),
        "rule_groups": groups,
        "mitre_ids": [],
        "mitre_tactics": [],
        "agent_id": None,
        "agent_name": clean(e.get("devname") or device, 128) or None,
        "agent_ip": None,
        "src_ip": clean(src, 64) or None,
        "location": clean(where, 300) or None,
        "raw": {"log_type": kind, **_raw(e)},
    }


def _get(c: PinnedClient, token: str, path: str, params: dict) -> Any:
    status, body = c.request("GET", f"{path}?{urllib.parse.urlencode(params)}", {"Authorization": f"Bearer {token}"})
    if status in (401, 403):
        raise PermissionError(f"FortiGate refused the API token ({status}): check the token, its read-only profile "
                              "and its trusted hosts (this server's address)")
    if status != 200:
        raise RuntimeError(f"FortiGate answered {status} for {path}")
    return body


def read_logs(c: PinnedClient, token: str, source: str, vdom: str, kind: str, since_ms: int) -> list[dict]:
    out: list[dict] = []
    for page in range(MAX_PAGES):
        params = {"vdom": vdom, "rows": ROWS, "start": page * ROWS, "filter": f"_metadata.timestamp>={since_ms}"}
        body = _get(c, token, f"/api/v2/log/{source}/{kind}", params)
        for _ in range(5):   # disk and FortiAnalyzer searches may run in the background
            if not isinstance(body, dict) or not body.get("session_id") or int(body.get("completed") or 100) >= 100:
                break
            body = _get(c, token, f"/api/v2/log/{source}/{kind}", {**params, "session_id": body["session_id"]})
        rows = (body.get("results") or []) if isinstance(body, dict) else []
        out += [r for r in rows if isinstance(r, dict)]
        if len(rows) < ROWS:
            break
    return out


def device_status(c: PinnedClient, token: str, vdom: str) -> dict:
    body = _get(c, token, "/api/v2/monitor/system/status", {"vdom": vdom})
    res = body.get("results") or {}
    return {"hostname": clean(res.get("hostname"), 64), "model": clean(res.get("model_name") or res.get("model"), 64),
            "version": clean(body.get("version"), 32), "build": body.get("build"),
            "serial": clean(body.get("serial"), 32)}


def _config(db: Session) -> dict:
    from .. import integrations
    s = integrations.settings(db, NAME)
    return {"vdom": str(s.get("vdom") or "root"), "log_source": str(s.get("log_source") or "disk"),
            "min_ips": str(s.get("ips_min_severity") or "high")}


def poll(db: Session, creds: dict) -> dict:
    cfg = _config(db)
    targets = [x for x in lan.wanted(db, NAME) if x in lan.applied(db, NAME)]
    if not targets:
        raise RuntimeError("the firewall does not allow the FortiGate address yet")
    token = creds.get("api_token") or ""
    if not token:
        raise PermissionError("API token missing")
    prev = db.get(ConnectorStatus, NAME)
    cursors = dict(((prev.detail or {}).get("cursors") or {}) if prev else {})
    last_err: Exception | None = None
    for ip, port in targets:   # the second address is the HA partner or a fallback
        try:
            c = lan.client(ip, port, creds)
            dev = device_status(c, token, cfg["vdom"])
            break
        except (OSError, PinError, PermissionError, RuntimeError) as e:
            last_err = e
    else:
        raise last_err or RuntimeError("FortiGate not reachable")
    floor = int((datetime.now(UTC) - BACKFILL).timestamp() * 1000)
    new, read = 0, 0
    for t, sub in LOG_TYPES:
        kind = f"{t}/{sub}"
        since = int(cursors.get(kind) or floor)
        entries = read_logs(c, token, cfg["log_source"], cfg["vdom"], kind, since)
        read += len(entries)
        rows = [r for r in (normalise(kind, e, dev["hostname"], cfg["min_ips"]) for e in entries) if r]
        new += lan.store_alerts(db, list({r["external_id"]: r for r in rows}.values()))
        db.commit()
        stamps = [m for m in (_ms(e) for e in entries) if m]
        if stamps:
            cursors[kind] = max(stamps)
    lan.incidents_after(db, new)
    return {"new_alerts": new, "logs_read": read, "device": dev, "address": f"{ip}:{port}",
            "log_source": cfg["log_source"], "cursors": cursors}


def connection_test(db: Session) -> tuple[bool, str, dict]:
    from ..vault import VaultError, read_kv
    try:
        creds = read_kv(f"connectors/{NAME}")
    except VaultError as e:
        creds, vault_err = {}, str(e)
    else:
        vault_err = ""
    ok, msg, extra, targets = lan.precheck(db, NAME, creds)
    if not ok:
        return False, (msg + (f" ({vault_err})" if vault_err and "trust" not in msg else "")), extra
    if not creds.get("api_token"):
        return False, "Certificate trusted. Now enter the API token and save", extra
    cfg = _config(db)
    ip, port = targets[0]
    c = lan.client(ip, port, creds, timeout=15)
    try:
        dev = device_status(c, creds["api_token"], cfg["vdom"])
        since = int((datetime.now(UTC) - timedelta(hours=24)).timestamp() * 1000)
        n = len(read_logs(c, creds["api_token"], cfg["log_source"], cfg["vdom"], "event/system", since)[:ROWS])
    except (OSError, PinError, PermissionError, RuntimeError, ValueError) as e:
        return False, str(e)[:480], extra
    tail = f" {msg}." if msg else ""
    return True, (f"Connected to {dev['hostname']} ({dev['model']}, FortiOS {dev['version']}) read-only; {n} system "
                  f"events in the {cfg['log_source']} log in the last 24 hours.{tail}"), {**extra, "device": dev}


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    lan.loop(NAME, poll, connection_test, poll_seconds=60)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
