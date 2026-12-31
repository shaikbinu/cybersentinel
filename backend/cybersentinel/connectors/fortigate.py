"""FortiGate connector (container cs-fortigate, module 8). Read-only: GET requests with a REST API token whose
administrator profile has read access only.

Every minute it reads the FortiGate's own logs through the REST API (log source chosen on the Integrations page:
disk, memory or the FortiAnalyzer the FortiGate sends to) and keeps the security-relevant entries as alerts:

- IPS and anomaly (DoS) detections at or above the chosen severity
- antivirus detections
- visits to malicious, phishing or spam sites (web filter), blocked or let through
- failed SSL VPN, administrator and firewall-authentication logins (they feed the brute-force rules)
- every successful SSL VPN login: a level 3 record when routine (the history of who logs in from where), an alert
  when its address failed to sign in within 24 hours or is on a known-bad list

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

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..feeds import clean
from ..models import Alert, ConnectorStatus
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
# API path per log type, in the order tried. FortiOS serves security-profile logs at /log/<source>/<type> (ips,
# virus, webfilter, anomaly) and event logs at /log/<source>/event/<subtype>; "utm/<type>" is the older form.
PATHS = {"utm/ips": ("ips", "utm/ips"), "utm/anomaly": ("anomaly", "utm/anomaly"), "utm/virus": ("virus", "utm/virus"),
         "utm/webfilter": ("webfilter", "utm/webfilter"), "event/vpn": ("event/vpn",),
         "event/system": ("event/system",), "event/user": ("event/user",)}


class NotAvailable(RuntimeError):
    """This log type is not served from this log source (HTTP 404): skipped, the others are still read."""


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


VPN_OK = "fgt-vpn-login-ok"
VPN_SUCCESS = {"tunnel-up", "ssl-login-success"}     # SSL VPN "tunnel up" event: the user signed in


TYPO_MAX = 4           # failed logins by a user before their own success that still read as a mistyped password
TYPO_LEVEL = 5         # kept as a record on Alerts; below every level that opens an incident


def vpn_fails(db: Session, ip: str, start: datetime, end: datetime) -> list[tuple[datetime, str]]:
    """(time, user name) of the failed SSL VPN logins from one address in a time span, newest first."""
    rows = db.execute(select(Alert.ts, Alert.raw).where(
        Alert.source == NAME, Alert.rule_id == "fgt-vpn-login-fail", Alert.src_ip == ip,
        Alert.ts >= start, Alert.ts <= end).order_by(Alert.ts.desc()).limit(2000)).all()
    return [(ts, str((raw or {}).get("user") or "")) for ts, raw in rows]


def name_of(value: object) -> str:
    """A login name as it is compared: lower case, without the spaces around it. The firewall logs a failed name as
    it was typed, and a name pasted with a space before it is still that person's name."""
    return str(value or "").strip().lower()


def same_name(name: str, known: set[str]) -> str:
    """The name in `known` a failed name stands for: itself, or the part before "@" when somebody typed their e-mail
    address in place of their login name. The cleaned name itself when it stands for none of them. Both forms count
    as one name, so they share the limit of TYPO_MAX tries."""
    n = name_of(name)
    local = n.split("@")[0]
    return local if n not in known and "@" in n and local in known else n


def own_typos(fails: list[tuple[datetime, str]], user: str, at: datetime) -> int:
    """The number of failed logins in the 24 hours before this user's login at `at`, when every one of them carries
    the same user name and there are at most TYPO_MAX: the user mistyping. 0 in every other case (no failure, another
    name tried from the address, more failures than a person makes)."""
    me = name_of(user)
    names = [u for ts, u in fails if at - timedelta(hours=24) <= ts <= at]
    if not me or not names or len(names) > TYPO_MAX or any(same_name(u, {me}) != me for u in names):
        return 0
    return len(names)


VPN_SEEN = "fgt-vpn-login"     # a routine login: a level 3 record, the history of who logs in from where
SEEN_LEVEL = 3
SHARED_USERS = 3       # failed names an address may have in a day whatever its size (else: half its users)
SHARED_SPAN = timedelta(days=30)


def vpn_logins(db: Session, ip: str, before: datetime, span: timedelta = SHARED_SPAN,
               settled: bool = True) -> list[tuple[datetime, str]]:
    """(time, user name) of the successful SSL VPN logins from one address in the time before `before`, newest first.
    With `settled`, a login that sits in an open incident nobody has settled is left out: it is a question, not
    proof that the user belongs to the address."""
    from ..incidents import OPEN
    from ..models import Incident, IncidentAlert
    q = select(Alert.ts, Alert.raw).where(
        Alert.source == NAME, Alert.rule_id.in_((VPN_OK, VPN_SEEN)), Alert.src_ip == ip, Alert.ts < before,
        Alert.ts >= before - span)
    if settled:
        q = q.where(Alert.id.not_in(
            select(IncidentAlert.alert_id).join(Incident, Incident.id == IncidentAlert.incident_id)
            .where(Incident.status.in_(OPEN), Incident.handled_auto.is_(False))))
    rows = db.execute(q.order_by(Alert.ts.desc()).limit(5000)).all()
    return [(ts, str((raw or {}).get("user") or "")) for ts, raw in rows]


def vpn_users(db: Session, ip: str, before: datetime, span: timedelta = SHARED_SPAN) -> set[str]:
    """The names (lower case) that got in from one address in the time before `before`: its users. Every successful
    login counts, also one in an open incident. At a busy shared address somebody mistypes every day, so every login
    there follows a failure and sits in an incident: left out, the address would never be known. What this set
    answers is narrow: "did this failed name ever get in from here?"."""
    return {name_of(u) for _, u in vpn_logins(db, ip, before, span, settled=False) if name_of(u)}


def colleagues(fails: list[tuple[datetime, str]], known: set[str], user: str, at: datetime) -> int:
    """The number of failed logins in the 24 hours before a login at `at`, when they read as the people at that
    address mistyping: every failed name also gets in from that address (or is the one logging in), the one logging
    in did not fail more than TYPO_MAX times, and no more than half of the address's users failed. 0 in every other
    case: a name that never got in from there (admin, root, a stranger), or more failures or names than people
    mistyping make. A colleague who fails again and again says nothing about this login: that is a matter of the
    colleague's own account and has its own incident (incidents._vpn_repeats)."""
    why, names = mistyping(fails, known, user, at)
    return 0 if why or not known else sum(names.values())


def mistyping(fails: list[tuple[datetime, str]], known: set[str], user: str,
              at: datetime) -> tuple[str, dict[str, int]]:
    """Why the failed logins in the 24 hours before a login at `at` do not read as the people at that address
    mistyping, with the failed names it is about and their counts: "stranger" (names that never got in from there),
    "many" (the one logging in failed more than TYPO_MAX times), "crowd" (more names than people mistyping make),
    "none" (no failed login). An empty reason when they do read as mistyping; the names are then all that failed.
    Names are compared cleaned (name_of, same_name): a space or the e-mail form does not make a stranger."""
    me = name_of(user)
    names: dict[str, int] = {}
    for ts, u in fails:
        if at - timedelta(hours=24) <= ts <= at:
            n = same_name(u, known | {me})
            names[n] = names.get(n, 0) + 1
    if not names:
        return "none", names
    strangers = {n: c for n, c in names.items() if n not in known and n != me}
    if strangers:
        return "stranger", strangers
    many = {n: c for n, c in names.items() if c > TYPO_MAX and n == me}
    if many:
        return "many", many
    if len(names) > max(SHARED_USERS, len(known) // 2):
        return "crowd", names
    return "", names


def keep_successes(db: Session, rows: list[dict]) -> list[dict]:
    """Every successful SSL VPN login is kept. A routine one (no failed login from its address in the previous 24
    hours, address on no known-bad list) is a level 3 record under its own rule: the history that tells a known
    user and a shared address. One after failures or from a listed address is level 12 (opens an incident), except
    when the failures are a few by the same user (a mistyped password) or by names that all get in from that address
    themselves (the people there mistyping): kept at TYPO_LEVEL as a record. Failures must be stored first."""
    from ..intel import Matcher
    out, m = [], None
    history: dict[str, set[str]] = {}
    batch = [(r["ts"], r["src_ip"], name_of((r.get("raw") or {}).get("user")))
             for r in rows if r["rule_id"] == VPN_OK and r["src_ip"]]
    for r in rows:
        if r["rule_id"] != VPN_OK:
            out.append(r)
            continue
        ip = r["src_ip"]
        tried = vpn_fails(db, ip, r["ts"] - timedelta(hours=24), r["ts"]) if ip else []
        fails = len(tried)
        m = m or Matcher.load(db)
        listed = m.match(ip) if ip else None
        if not fails and not listed:
            if not ip:                # no address: nothing to learn from it
                continue
            r.update(rule_id=VPN_SEEN, level=SEEN_LEVEL, severity="low", rule_description="SSL VPN login",
                     rule_groups=["fortigate", "vpn", "login_record"])
            out.append(r)
            continue
        user = str((r.get("raw") or {}).get("user") or "")
        typos = 0 if listed else own_typos(tried, user, r["ts"])
        why = (f"after {fails} failed login(s) from the same address in 24 hours" if fails else "") + \
              (" and " if fails and listed else "") + ("from an address on a known-bad list" if listed else "")
        if typos:
            r["level"], r["severity"] = TYPO_LEVEL, "medium"
            why = f"after {typos} failed login(s) by the same user (mistyped password)"
        elif fails and not listed:
            if ip not in history:
                history[ip] = vpn_users(db, ip, r["ts"])
            # Logins read in the same pass count too: the one who mistyped often gets in seconds later.
            known = history[ip] | {u for ts, a, u in batch if a == ip and u and ts <= r["ts"]}
            mates = colleagues(tried, known, user, r["ts"])
            if mates:
                r["level"], r["severity"] = TYPO_LEVEL, "medium"
                why = (f"after {mates} failed login(s) by users of this shared address ({len(known)} users log in "
                       "from it; mistyped passwords)")
        r["rule_description"] = clean(f"SSL VPN login succeeded from {ip} {why}", 300)
        out.append(r)
    return out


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
        if cat not in MALICIOUS_WEB:
            return None
        site = clean(e.get("hostname") or e.get("url"), 200)
        if blocked:
            return 8, f"fgt-web-{e.get('cat') or cat[:12]}", f"Blocked {clean(e.get('catdesc'), 40)} site: {site}", \
                ["fortigate", "web", "malicious_site"]
        # Logged but let through (web filter in monitor mode or an override): an internal host reached the site
        return 10, f"fgt-webok-{e.get('cat') or cat[:12]}", \
            f"Allowed visit to {clean(e.get('catdesc'), 40)} site: {site}", \
            ["fortigate", "web", "malicious_site", "allowed"]
    if kind == "event/vpn":
        # User names stay in the alert's data (raw.user), never in the title: they are attacker-chosen text.
        if action == "ssl-login-fail":
            return 5, "fgt-vpn-login-fail", "SSL VPN login failed", ["fortigate", "vpn", "authentication_failed"]
        if action in VPN_SUCCESS:
            # Level 12 only from an address with recent failed logins or on a known-bad list (see keep_successes)
            return 12, VPN_OK, "SSL VPN login succeeded", ["fortigate", "vpn", "authentication_success"]
        return None
    if kind == "event/system":
        desc = str(e.get("logdesc") or "").lower()
        src = str(e.get("srcip") or "")
        outside = bool(src) and not _private_ip(src)
        if desc == "admin login successful":
            # Kept for the admin activity list; from an internet address it needs a look
            return (10 if outside else 3), "fgt-admin-login-ok", \
                "FortiGate administrator signed in" + (" from an internet address" if outside else ""), \
                ["fortigate", "admin", "admin_login"]
        if "configured" in desc or "added" in desc and e.get("cfgpath"):
            if not e.get("cfgpath"):
                return None
            return (10 if outside else 5), "fgt-config-change", \
                f"FortiGate configuration changed: {clean(e.get('cfgpath'), 120)}" + \
                (f" ({clean(e.get('cfgobj'), 60)})" if e.get("cfgobj") else "") + \
                (" from an internet address" if outside else ""), ["fortigate", "admin", "config_change"]
        if desc == "admin login disabled":
            return 10, "fgt-admin-locked", "FortiGate administrator account locked out", \
                ["fortigate", "admin", "authentication_failures"]
        if desc != "admin login failed":
            return None
        return 7, "fgt-admin-login-fail", "FortiGate administrator login failed", \
            ["fortigate", "admin", "authentication_failed"]
    if kind == "event/user":
        status = str(e.get("status") or "").lower()
        if status not in ("failure", "failed") or "auth" not in action:
            return None
        return 5, "fgt-auth-fail", "Firewall user authentication failed", \
            ["fortigate", "authentication_failed"]
    return None


def _private_ip(ip: str) -> bool:
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return a.is_private or a.is_loopback or a.is_link_local


def normalise(kind: str, e: dict, device: str, min_ips: str = "high") -> dict | None:
    c = classify(kind, e, min_ips)
    ms = _ms(e)
    if c is None or ms is None:
        return None
    level, rule_id, desc, groups = c
    if str(e.get("action") or "").lower() in BLOCKED:
        groups = [*groups, "blocked"]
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
    if status == 404:
        raise NotAvailable(f"FortiGate answered 404 for {path}")
    if status != 200:
        raise RuntimeError(f"FortiGate answered {status} for {path}")
    return body


def read_logs(c: PinnedClient, token: str, source: str, vdom: str, kind: str, since_ms: int,
              paths: dict | None = None) -> list[dict]:
    """Entries of one log type since since_ms. paths (optional) remembers which API path worked for each type.
    Raises NotAvailable when no path for this type exists on this log source."""
    out: list[dict] = []
    known = (paths or {}).get(kind)
    candidates = [known] if known else list(PATHS.get(kind, (kind,)))
    path = ""
    for page in range(MAX_PAGES):
        params = {"vdom": vdom, "rows": ROWS, "start": page * ROWS, "filter": f"_metadata.timestamp>={since_ms}"}
        if page == 0:
            for i, cand in enumerate(candidates):
                path = f"/api/v2/log/{source}/{cand}"
                try:
                    body = _get(c, token, path, params)
                except NotAvailable:
                    if i == len(candidates) - 1:
                        raise
                    continue
                if paths is not None:
                    paths[kind] = cand
                break
        else:
            body = _get(c, token, path, params)
        for _ in range(5):   # disk and FortiAnalyzer searches may run in the background
            if not isinstance(body, dict) or not body.get("session_id") or int(body.get("completed") or 100) >= 100:
                break
            body = _get(c, token, path, {**params, "session_id": body["session_id"]})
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


SNAPSHOT_EVERY = 300       # seconds between device snapshots (health, VPN, policies, denied traffic)


def _try(fn, *args):
    """A snapshot part: None when this FortiOS or the token's profile does not offer it (403/404/other)."""
    try:
        return fn(*args)
    except (NotAvailable, PermissionError, RuntimeError, OSError, ValueError, TypeError, AttributeError) as e:
        log.info("fortigate snapshot part skipped: %s", e)
        return None


def _health(c, token, vdom):
    body = _get(c, token, "/api/v2/monitor/system/resource/usage",
                {"vdom": vdom, "resource": "cpu,mem,session,disk", "interval": "1-min"})
    res = body.get("results") or {}

    def cur(k):
        v = res.get(k)
        v = v[0] if isinstance(v, list) and v else v
        return v.get("current") if isinstance(v, dict) else None
    return {"cpu": cur("cpu"), "memory": cur("mem"), "sessions": cur("session"), "disk": cur("disk")}


def _ha(c, token, vdom):
    rows = _get(c, token, "/api/v2/monitor/system/ha-peer", {"vdom": vdom}).get("results") or []
    return [{"hostname": clean(r.get("hostname"), 64), "serial": clean(r.get("serial_no"), 32),
             "priority": r.get("priority")} for r in rows if isinstance(r, dict)][:4]


def _ssl_vpn(c, token, vdom):
    rows = _get(c, token, "/api/v2/monitor/vpn/ssl", {"vdom": vdom}).get("results") or []
    out = []
    for r in rows[:200]:
        if not isinstance(r, dict):
            continue
        subs = [x for x in r.get("subsessions") or [] if isinstance(x, dict)]
        out.append({"user": clean(r.get("user_name"), 128), "from": clean(r.get("remote_host"), 64),
                    "since": r.get("last_login_time"), "tunnel_ip": clean((subs[0] if subs else {}).get("aip"), 64),
                    "duration": r.get("duration")})
    return out


def _ipsec(c, token, vdom):
    rows = _get(c, token, "/api/v2/monitor/vpn/ipsec", {"vdom": vdom}).get("results") or []
    out = []
    for r in rows[:100]:
        if not isinstance(r, dict):
            continue
        p2 = [x for x in r.get("proxyid") or [] if isinstance(x, dict)]
        up = sum(str(x.get("status")).lower() == "up" for x in p2)
        out.append({"name": clean(r.get("name"), 64), "peer": clean(r.get("rgwy"), 64), "up": up, "total": len(p2),
                    "in_bytes": r.get("incoming_bytes"), "out_bytes": r.get("outgoing_bytes")})
    return out


def _policies(c, token, vdom):
    stats = _get(c, token, "/api/v2/monitor/firewall/policy", {"vdom": vdom}).get("results") or []
    names = {}
    try:
        for r in _get(c, token, "/api/v2/cmdb/firewall/policy",
                      {"vdom": vdom, "format": "policyid|name|action"}).get("results") or []:
            if isinstance(r, dict):
                names[r.get("policyid")] = (clean(r.get("name"), 64), clean(r.get("action"), 16))
    except (NotAvailable, PermissionError, RuntimeError):
        pass                                          # the token's profile may not read the configuration
    out = []
    for r in stats:
        if not isinstance(r, dict) or r.get("policyid") is None:
            continue
        n, act = names.get(r.get("policyid"), (None, None))
        out.append({"id": r.get("policyid"), "name": n, "action": act, "bytes": int(r.get("bytes") or 0),
                    "hits": int(r.get("hit_count") or 0), "sessions": int(r.get("active_sessions") or 0),
                    "last_used": r.get("last_used")})
    out.sort(key=lambda x: -x["bytes"])
    return out[:25]


def _denied(c, token, source, vdom):
    """The latest denied sessions (up to 1000, last hour): top blocked sources, destinations and services."""
    since = int((datetime.now(UTC) - timedelta(hours=1)).timestamp() * 1000)
    q = urllib.parse.urlencode([("vdom", vdom), ("rows", 1000), ("start", 0),
                                ("filter", f"_metadata.timestamp>={since}"), ("filter", "action==deny")])
    status, body = c.request("GET", f"/api/v2/log/{source}/traffic/forward?{q}", {"Authorization": f"Bearer {token}"})
    if status != 200 or not isinstance(body, dict):
        raise NotAvailable(f"traffic log answered {status}")
    rows = [r for r in body.get("results") or [] if isinstance(r, dict) and str(r.get("action")).lower() == "deny"]
    from collections import Counter

    def top(key):
        return [{"value": str(v), "count": n} for v, n in Counter(
            str(key(r)) for r in rows if key(r)).most_common(10)]
    return {"sessions": len(rows),
            "sources": top(lambda r: r.get("srcip")),
            "source_countries": top(lambda r: r.get("srccountry") if r.get("srccountry") != "Reserved" else None),
            "destinations": top(lambda r: f"{r.get('dstip')}:{r.get('dstport')}" if r.get("dstip") else None),
            "services": top(lambda r: r.get("service")),
            "policies": top(lambda r: r.get("policyid"))}


def snapshot(c, token: str, source: str, vdom: str) -> dict:
    """Device state for the Network Security page, read-only monitor calls; a part the token may not read is left
    out (None)."""
    return {"at": datetime.now(UTC).isoformat(), "health": _try(_health, c, token, vdom),
            "ha": _try(_ha, c, token, vdom), "ssl_vpn": _try(_ssl_vpn, c, token, vdom),
            "ipsec": _try(_ipsec, c, token, vdom), "policies": _try(_policies, c, token, vdom),
            "denied": _try(_denied, c, token, source, vdom)}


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
    paths: dict[str, str] = dict(((prev.detail or {}).get("paths") or {}) if prev else {})
    if prev and (prev.detail or {}).get("log_source") != cfg["log_source"]:
        paths = {}
    unavailable: list[str] = []
    for t, sub in LOG_TYPES:
        kind = f"{t}/{sub}"
        since = int(cursors.get(kind) or floor)
        try:
            entries = read_logs(c, token, cfg["log_source"], cfg["vdom"], kind, since, paths)
        except NotAvailable:
            unavailable.append(sub)      # not kept in this log source: the other types are still read
            continue
        read += len(entries)
        rows = [r for r in (normalise(kind, e, dev["hostname"], cfg["min_ips"]) for e in entries) if r]
        rows = list({r["external_id"]: r for r in rows}.values())
        ok = [r for r in rows if r["rule_id"] == VPN_OK]
        new += lan.store_alerts(db, [r for r in rows if r["rule_id"] != VPN_OK])
        db.commit()
        if ok:                         # after the failures of this batch are stored
            new += lan.store_alerts(db, keep_successes(db, ok))
            db.commit()
        stamps = [m for m in (_ms(e) for e in entries) if m]
        if stamps:
            cursors[kind] = max(stamps)
    lan.incidents_after(db, new)
    snap = (prev.detail or {}).get("snapshot") if prev else None
    if not snap or (datetime.now(UTC) - datetime.fromisoformat(snap["at"])).total_seconds() >= SNAPSHOT_EVERY:
        snap = snapshot(c, token, cfg["log_source"], cfg["vdom"])
    if len(unavailable) == len(LOG_TYPES):
        raise RuntimeError(f"the FortiGate serves none of the log types from its {cfg['log_source']} log: choose "
                           "another log source on the card")
    return {"new_alerts": new, "logs_read": read, "device": dev, "address": f"{ip}:{port}",
            "log_source": cfg["log_source"], "cursors": cursors, "paths": paths, "unavailable": unavailable,
            "snapshot": snap}


def connection_test(db: Session) -> tuple[bool, str, dict]:
    from .. import integrations
    from ..vault import VaultError, read_kv
    try:
        creds = read_kv(integrations.vault_path(db, NAME))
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
        counts, missing = {}, []
        for t, sub in LOG_TYPES:   # one page each: which log types this log source serves
            try:
                counts[sub] = len(read_logs(c, creds["api_token"], cfg["log_source"], cfg["vdom"], f"{t}/{sub}",
                                            since)[:ROWS])
            except NotAvailable:
                missing.append(sub)
    except (OSError, PinError, PermissionError, RuntimeError, ValueError) as e:
        return False, str(e)[:480], extra
    if not counts:
        return False, (f"Connected to {dev['hostname']}, but its {cfg['log_source']} log serves none of the log types: "
                       "choose another log source"), {**extra, "device": dev}
    tail = f" {msg}." if msg else ""
    seen = ", ".join(f"{k} {v}{'+' if v >= ROWS else ''}" for k, v in counts.items())
    gap = f" Not in this log source (skipped): {', '.join(missing)}." if missing else ""
    return (True, (f"Connected to {dev['hostname']} ({dev['model']}, FortiOS {dev['version']}) read-only. "
                   f"Entries in the {cfg['log_source']} log in the last 24 hours: {seen}.{gap}{tail}"),
            {**extra, "device": dev})


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    lan.loop(NAME, poll, connection_test, poll_seconds=60)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
