"""Palo Alto Networks firewall connector (container cs-paloalto). Read-only: it only sends GET requests to the PAN-OS
XML API with the API key of an administrator whose role is read-only (Superuser (read-only), or a custom role with
XML API Log and Operational Requests only). It never sends configuration, commit or User-ID requests.

Every minute it reads the firewall's own logs (log queries) and keeps the security-relevant entries as alerts:

- threat log: vulnerability exploits (IPS), spyware and command-and-control, scans and floods at or above the chosen
  severity, and every antivirus or WildFire virus detection
- URL filtering: visits to malware, phishing, command-and-control, ransomware and grayware sites, blocked or let through
- WildFire: files judged malicious, phishing or grayware
- GlobalProtect: failed logins, and a successful login only from an address that failed within 24 hours or is on a
  known-bad list
- system: failed authentications, locked accounts and administrator sign-ins (from an internet address it needs a look)
- configuration: every change, with who made it and from where

Traffic logs and routine events stay on the firewall. Every five minutes it also reads device state with "show"
commands (sessions, high availability, GlobalProtect users, IPsec tunnels, management load, denied traffic).

Run:  python -m cybersentinel.connectors.paloalto            (loop)
      python -m cybersentinel.connectors.paloalto --health   (exit 0 if the loop is alive)
"""

import http.client
import ipaddress
import json
import logging
import re
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET  # noqa: S405  (DTDs and entities are refused before parsing, see _parse)
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..feeds import clean
from ..models import Alert, ConnectorStatus
from . import lan
from .wazuh import MAX_BODY, PinError, PinnedClient, fingerprint

log = logging.getLogger("cybersentinel.connectors.paloalto")
NAME = "paloalto"
ROWS = 500
MAX_PAGES = 4               # per log type and pass
MAX_RAW = 16 * 1024
BACKFILL = timedelta(hours=1)
SNAPSHOT_EVERY = 300        # seconds between device snapshots

# log type -> server-side filter (keeps the firewall from sending what would be dropped anyway)
MALICIOUS_URL = ("malware", "phishing", "command-and-control", "ransomware", "grayware")
FILTERS = {
    "threat": "((subtype neq file) and (subtype neq data))",
    "url": "(" + " or ".join(f"(category eq {c})" for c in MALICIOUS_URL) + ")",
    "wildfire": "(category neq benign)",
    "globalprotect": "",
    "system": "((subtype eq auth) or (subtype eq globalprotect) or (eventid eq auth-fail))",
    "config": "",
}
LOG_TYPES = tuple(FILTERS)

BLOCKED = {"deny", "drop", "drop-all", "drop-all-packets", "drop-icmp", "reset-client", "reset-server", "reset-both",
           "block", "block-url", "block-ip", "block-continue", "block-override", "sinkhole", "override-lockout",
           "blocked"}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")
CHANGE_CMDS = {"set", "edit", "delete", "move", "rename", "clone", "multi-clone", "add", "create", "override",
               "load", "upload", "import"}
GP_OK = "pan-gp-login-ok"
GP_FAIL = ("pan-gp-login-fail", "pan-auth-fail")


class NotAvailable(RuntimeError):
    """This log type is not offered by this PAN-OS version: skipped, the others are still read."""


class ApiError(RuntimeError):
    """The firewall answered status="error"."""


# -- HTTPS and XML ----------------------------------------------------------------------------------------------------

class XmlClient(PinnedClient):
    """PinnedClient that returns the raw body (the XML API does not answer JSON). Nothing is sent until the
    certificate matches the trusted fingerprint."""

    def get(self, path: str, headers: dict[str, str]) -> tuple[int, bytes]:
        conn = http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=self.ctx)
        try:
            conn.connect()
            der = conn.sock.getpeercert(binary_form=True) if conn.sock else None
            if not der or fingerprint(der) != self.pin:
                raise PinError(f"certificate of {self.host}:{self.port} does not match the pinned fingerprint")
            conn.request("GET", path, headers={"Accept": "application/xml", **headers})
            r = conn.getresponse()
            raw = r.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise ValueError("response too large")
            return r.status, raw
        finally:
            conn.close()


def client(ip: str, port: int, creds: dict, timeout: float = 30) -> XmlClient:
    pin = (creds.get(lan.pin_key(ip, port)) or "").replace(":", "").lower()
    if not pin:
        raise PinError(f"the certificate of {ip}:{port} is not trusted yet: run a connection test and trust it")
    return XmlClient(f"https://{ip}:{port}", pin, timeout=timeout)


def _parse(raw: bytes) -> ET.Element:
    head = raw[:4096].upper()
    if b"<!DOCTYPE" in head or b"<!ENTITY" in raw.upper():
        raise ValueError("the answer contains a DTD or entity declaration: refused")
    try:
        return ET.fromstring(raw)  # noqa: S314  (no DTD or entities, checked above)
    except ET.ParseError as e:
        text = raw[:200].decode("utf-8", "replace")
        page = "a web page" if "<html" in text.lower() else "not XML"
        raise RuntimeError(f"the answer is {page} ({e}): check the address points at the firewall's "
                           "management interface") from None


def _msg(root: ET.Element) -> str:
    bits = [" ".join((x.text or "").split()) for x in root.iter() if x.tag in ("msg", "line", "member") and x.text]
    return clean("; ".join(b for b in bits if b), 300) or "no message"


def call(c, key: str, params: dict) -> ET.Element:
    """One XML API request. Raises PermissionError for a refused key, ApiError for status="error"."""
    status, raw = c.get("/api/?" + urllib.parse.urlencode(params), {"X-PAN-KEY": key})
    root = _parse(raw) if raw and raw.strip() else None
    if status in (401, 403) or (root is not None and root.get("code") == "403"):
        raise PermissionError(f"the firewall refused the API key ({status}): check the key and that the "
                              "administrator's role allows the XML API (Log and Operational Requests)")
    if root is None:
        raise RuntimeError(f"the firewall answered {status} with an empty body")
    if root.get("status") != "success":
        raise ApiError(f"the firewall answered an error: {_msg(root)}")
    if status != 200:
        raise RuntimeError(f"the firewall answered {status}")
    return root


def op(c, key: str, cmd: str) -> ET.Element:
    """An operational "show" command (only these are ever sent)."""
    assert cmd.startswith("<show>"), "only show commands"
    return call(c, key, {"type": "op", "cmd": cmd})


def _entry(e: ET.Element) -> dict:
    out: dict[str, Any] = dict(e.attrib)
    for ch in e:
        if len(ch):
            out[ch.tag] = ",".join((m.text or "").strip() for m in ch if (m.text or "").strip())
        else:
            out[ch.tag] = (ch.text or "").strip()
    return out


# -- Time --------------------------------------------------------------------------------------------------------------

_CLOCK = re.compile(r"\w{3}\s+(\w{3})\s+(\d{1,2})\s+(\d\d):(\d\d):(\d\d)\s+\S+\s+(\d{4})")


def clock_offset(text: str, now: datetime | None = None) -> int:
    """Minutes the firewall's clock (its configured time zone) is ahead of UTC, from "show clock", e.g.
    "Thu Dec 17 14:05:12 +04 2026" -> 240. Rounded to 15 minutes; 0 if unreadable."""
    m = _CLOCK.search(text or "")
    if not m:
        return 0
    try:
        local = datetime.strptime(" ".join(m.groups()), "%b %d %H %M %S %Y")
    except ValueError:
        return 0
    now = (now or datetime.now(UTC)).replace(tzinfo=None)
    return round((local - now).total_seconds() / 900) * 15


def _ts(e: dict, offset: int) -> datetime | None:
    """Event time in UTC: the high-resolution timestamp (with its offset, PAN-OS 10+), else time_generated or
    receive_time in the firewall's time zone."""
    hr = e.get("high_res_timestamp") or e.get("time_generated_high_res")
    if hr:
        try:
            dt = datetime.fromisoformat(str(hr).replace("Z", "+00:00"))
            return dt.astimezone(UTC) if dt.tzinfo else (dt - timedelta(minutes=offset)).replace(tzinfo=UTC)
        except ValueError:
            pass
    for k in ("time_generated", "receive_time"):
        try:
            dt = datetime.strptime(str(e.get(k) or ""), "%Y/%m/%d %H:%M:%S")
        except ValueError:
            continue
        return (dt - timedelta(minutes=offset)).replace(tzinfo=UTC)
    return None


def local_text(dt: datetime, offset: int) -> str:
    return (dt.astimezone(UTC).replace(tzinfo=None) + timedelta(minutes=offset)).strftime("%Y/%m/%d %H:%M:%S")


# -- Classification ---------------------------------------------------------------------------------------------------

INTERNAL = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                              "127.0.0.0/8", "169.254.0.0/16", "fc00::/7", "fe80::/10", "::1/128")]


def _private_ip(ip: str) -> bool:
    """Internal (RFC 1918, CGNAT, loopback, link-local, IPv6 ULA) or unreadable. Documentation ranges such as
    198.51.100.0/24 count as internet addresses here, unlike ipaddress.is_private."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(a.version == n.version and a in n for n in INTERNAL)


_FROM = re.compile(r"[Ff]rom:?\s*([0-9a-fA-F:.]{3,45}[0-9a-fA-F])")


def from_ip(e: dict) -> str | None:
    """The address a system-log authentication came from ("... From: 203.0.113.9.")."""
    m = _FROM.search(str(e.get("opaque") or e.get("description") or ""))
    return m.group(1) if m else None


def _threat_name(e: dict) -> str:
    return clean(re.sub(r"\(\d+\)$", "", str(e.get("threatid") or e.get("threat_name") or "")).strip(), 200) \
        or "detection"


def _tid(e: dict) -> str:
    t = str(e.get("tid") or "")
    if not t:
        m = re.search(r"\((\d+)\)$", str(e.get("threatid") or ""))
        t = m.group(1) if m else clean(e.get("threatid"), 16)
    return t or "x"


def _url_class(e: dict, blocked: bool) -> tuple[int, str, str, list[str]] | None:
    cats = {c.strip().lower() for c in f"{e.get('category') or ''},{e.get('url_category_list') or ''}".split(",")}
    bad = [c for c in MALICIOUS_URL if c in cats]
    if not bad:
        return None
    cat = bad[0]
    site = clean(e.get("misc") or e.get("url"), 200)
    if cat == "grayware":
        return (4 if blocked else 6), f"pan-url{'' if blocked else 'ok'}-{cat}", \
            f"{'Blocked' if blocked else 'Allowed'} grayware site: {site}", ["paloalto", "web", "grayware"]
    if blocked:
        return 8, f"pan-url-{cat}", f"Blocked {cat} site: {site}", ["paloalto", "web", "malicious_site"]
    return 10, f"pan-urlok-{cat}", f"Allowed visit to {cat} site: {site}", \
        ["paloalto", "web", "malicious_site", "allowed"]


def _wildfire(e: dict, blocked: bool) -> tuple[int, str, str, list[str]] | None:
    verdict = str(e.get("category") or "").lower()
    if verdict not in ("malicious", "phishing", "grayware", "malware"):
        return None
    name = clean(e.get("misc") or e.get("filename"), 160) or "file"
    ftype = clean(e.get("filetype"), 30)
    level = 5 if verdict == "grayware" else 10 if blocked else 12
    return level, f"pan-wf-{verdict}", f"WildFire {verdict}: {name}" + (f" ({ftype})" if ftype else ""), \
        ["paloalto", "malware", "wildfire"]


def classify(kind: str, e: dict, min_sev: str = "high") -> tuple[int, str, str, list[str]] | None:
    """(level, rule id, description, groups) for a log entry worth an alert, else None. Pure function."""
    action = str(e.get("action") or "").lower()
    blocked = action in BLOCKED
    if kind == "threat":
        sub = str(e.get("subtype") or "").lower()
        if sub in ("virus", "wildfire-virus"):
            what = f"Malware: {_threat_name(e)} ({action or 'detected'})"
            return (10 if blocked else 12), f"pan-av-{_tid(e)}", what, ["paloalto", "malware"]
        if sub == "url":
            return _url_class(e, blocked)
        if sub == "wildfire":
            return _wildfire(e, blocked)
        if sub not in ("vulnerability", "spyware", "scan", "flood", "packet"):
            return None
        sev = str(e.get("severity") or "").lower()
        if sev not in SEVERITY_ORDER or SEVERITY_ORDER.index(sev) > SEVERITY_ORDER.index(min_sev):
            return None
        level = {"critical": (12, 10), "high": (10, 8), "medium": (7, 6), "low": (5, 4),
                 "informational": (3, 3)}[sev][blocked]
        what, tag, grp = {"vulnerability": ("IPS", "ips", "ips"), "spyware": ("Spyware / C2", "spy", "c2")}.get(
            sub, ("Scan or flood", "dos", "dos"))
        return level, f"pan-{tag}-{_tid(e)}", f"{what}: {_threat_name(e)} ({action or 'detected'})", \
            ["paloalto", grp, sev]
    if kind == "url":
        return _url_class(e, blocked)
    if kind == "wildfire":
        return _wildfire(e, blocked)
    if kind == "globalprotect":
        # User names stay in the alert's data, never in the title: they are attacker-chosen text.
        status = str(e.get("status") or "").lower()
        event = str(e.get("eventid") or "").lower()
        if "auth" not in event and "login" not in event:
            return None
        if status in ("failure", "failed", "fail"):
            return 5, "pan-gp-login-fail", "GlobalProtect login failed", ["paloalto", "vpn", "authentication_failed"]
        if status == "success" and event.startswith("gateway"):
            return 12, GP_OK, "GlobalProtect login succeeded", ["paloalto", "vpn", "authentication_success"]
        return None
    if kind == "system":
        event = str(e.get("eventid") or "").lower()
        text = str(e.get("opaque") or e.get("description") or "").lower()
        src = from_ip(e)
        outside = bool(src) and not _private_ip(src)
        if event.startswith("globalprotect") and "fail" in event:
            return 5, "pan-gp-login-fail", "GlobalProtect login failed", ["paloalto", "vpn", "authentication_failed"]
        if event.startswith("globalprotect") and ("succ" in event or "success" in event) and "gateway" in event:
            return 12, GP_OK, "GlobalProtect login succeeded", ["paloalto", "vpn", "authentication_success"]
        if "locked" in text and ("user" in text or "account" in text):
            return 10, "pan-account-locked", "Account locked out on the firewall", \
                ["paloalto", "admin", "authentication_failures"]
        if event == "auth-fail":
            return 5, "pan-auth-fail", "Authentication failed on the firewall" + \
                (" from an internet address" if outside else ""), ["paloalto", "authentication_failed"]
        if "logged in via" in text or event in ("admin-login", "login-success"):
            return (10 if outside else 3), "pan-admin-login-ok", \
                "Firewall administrator signed in" + (" from an internet address" if outside else ""), \
                ["paloalto", "admin", "admin_login"]
        return None
    if kind == "config":
        cmd = str(e.get("cmd") or "").lower()
        if cmd not in CHANGE_CMDS or str(e.get("result") or "succeeded").lower() not in ("succeeded", "submitted"):
            return None
        host = str(e.get("host") or "")
        outside = bool(host) and not _private_ip(host)
        path = clean(re.sub(r"^\s*vsys\s+\S+\s+", "", str(e.get("path") or "")), 120)
        what = f"Firewall configuration changed: {cmd} {path}".strip()
        what += " from an internet address" if outside else ""
        return (10 if outside else 5), "pan-config-change", what, ["paloalto", "admin", "config_change"]
    return None


def _raw(e: dict) -> dict:
    raw = {k: v for k, v in e.items() if v not in ("", None)}
    if len(json.dumps(raw, default=str)) > MAX_RAW:
        raw = {k: (v[:500] if isinstance(v, str) else v) for k, v in list(raw.items())[:80]}
    return raw


def normalise(kind: str, e: dict, device: str, offset: int = 0, min_sev: str = "high") -> dict | None:
    c = classify(kind, e, min_sev)
    ts = _ts(e, offset)
    if c is None or ts is None:
        return None
    level, rule_id, desc, groups = c
    if str(e.get("action") or "").lower() in BLOCKED and "blocked" not in groups:
        groups = [*groups, "blocked"]
    if kind == "system":
        src = from_ip(e)
    elif kind == "config":
        src = e.get("host")
    elif kind == "globalprotect":
        src = e.get("public_ip") or e.get("src")
    else:
        src = e.get("src")
    dst, port = e.get("dst"), e.get("dport")
    where = f"{src or '?'} -> {dst}{':' + str(port) if port and str(port) != '0' else ''}" if dst else None
    return {
        "source": NAME,
        "external_id": lan.external_id("pan", e.get("serial") or device, kind, e.get("seqno") or e.get("logid"),
                                       e.get("receive_time"), src, rule_id),
        "ts": ts,
        "severity": "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 5 else "low",
        "level": level,
        "rule_id": clean(rule_id, 32),
        "rule_description": clean(desc, 300),
        "rule_groups": groups,
        "mitre_ids": [],
        "mitre_tactics": [],
        "agent_id": None,
        "agent_name": clean(e.get("device_name") or device, 128) or None,
        "agent_ip": None,
        "src_ip": clean(src, 64) or None,
        "location": clean(where, 300) or None,
        "raw": {"log_type": kind, **_raw(e)},
    }


def keep_successes(db: Session, rows: list[dict]) -> list[dict]:
    """A successful GlobalProtect login is routine; keep it (level 12, opens an incident) only when its address failed
    to sign in within the previous 24 hours or is on a known-bad list. Failures must be stored first."""
    from ..intel import Matcher
    out, m = [], None
    for r in rows:
        if r["rule_id"] != GP_OK:
            out.append(r)
            continue
        ip = r["src_ip"]
        fails = db.execute(select(func.count()).select_from(Alert).where(
            Alert.source == NAME, Alert.rule_id.in_(GP_FAIL), Alert.src_ip == ip,
            Alert.ts <= r["ts"], Alert.ts >= r["ts"] - timedelta(hours=24))).scalar_one() if ip else 0
        m = m or Matcher.load(db)
        listed = m.match(ip) if ip else None
        if not fails and not listed:
            continue
        why = (f"after {fails} failed login(s) from the same address in 24 hours" if fails else "") + \
              (" and " if fails and listed else "") + ("from an address on a known-bad list" if listed else "")
        r["rule_description"] = clean(f"GlobalProtect login succeeded from {ip} {why}", 300)
        out.append(r)
    return out


# -- Reading ----------------------------------------------------------------------------------------------------------

def _wait(c, key: str, job: str, tries: int = 30) -> list[dict]:
    for _ in range(tries):
        root = call(c, key, {"type": "log", "action": "get", "job-id": job})
        if (root.findtext("./result/job/status") or "").upper() == "FIN":
            logs = root.find("./result/log/logs")
            return [_entry(x) for x in logs.findall("entry")] if logs is not None else []
        time.sleep(1)
    try:   # stop our own search job so it does not keep the firewall busy (a log job, not configuration)
        call(c, key, {"type": "log", "action": "finish", "job-id": job})
    except (ApiError, PermissionError, RuntimeError, OSError, ValueError) as e:
        log.info("paloalto: could not stop log job %s: %s", job, e)
    raise RuntimeError(f"the firewall's log search did not finish within {tries} seconds")


def read_logs(c, key: str, kind: str, since_local: str, pages: int = MAX_PAGES) -> list[dict]:
    """Entries of one log type received since since_local (firewall time), oldest first. Raises NotAvailable when
    this PAN-OS does not know the log type."""
    q = f"(receive_time geq '{since_local}')" + (f" and {FILTERS[kind]}" if FILTERS.get(kind) else "")
    out: list[dict] = []
    for page in range(pages):
        params = {"type": "log", "log-type": kind, "nlogs": ROWS, "skip": page * ROWS, "dir": "forward", "query": q}
        try:
            root = call(c, key, params)
        except ApiError as e:
            if page == 0:
                raise NotAvailable(str(e)) from None
            raise
        job = root.findtext("./result/job")
        if not job:
            raise RuntimeError(f"the firewall did not start a {kind} log search: {_msg(root)}")
        rows = _wait(c, key, job.strip())
        out += rows
        if len(rows) < ROWS:
            break
    return out


def device_status(c, key: str) -> dict:
    s = op(c, key, "<show><system><info></info></system></show>").find("./result/system")
    g = (lambda k: clean(s.findtext(k), 64) if s is not None else "")  # noqa: E731
    return {"hostname": g("hostname") or g("devicename"), "model": g("model"), "serial": g("serial"),
            "version": g("sw-version"), "ip": g("ip-address"), "uptime": g("uptime"),
            "content": {"app": g("app-version"), "threat": g("threat-version"), "antivirus": g("av-version"),
                        "wildfire": g("wildfire-version"), "url": g("url-filtering-version")},
            "threat_release": g("threat-release-date"), "multi_vsys": g("multi-vsys")}


def device_clock(c, key: str) -> int:
    root = op(c, key, "<show><clock></clock></show>")
    return clock_offset(root.findtext("./result") or "")


def _try(fn, *args):
    """A snapshot part: None when this PAN-OS or the administrator's role does not offer it."""
    try:
        return fn(*args)
    except (NotAvailable, ApiError, PermissionError, RuntimeError, OSError, ValueError, TypeError,
            AttributeError) as e:
        log.info("paloalto snapshot part skipped: %s", e)
        return None


def _int(v) -> int | None:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _sessions(c, key):
    r = op(c, key, "<show><session><info></info></session></show>").find("./result")
    if r is None:
        return None
    n = {k: _int(r.findtext(k)) for k in ("num-active", "num-max", "num-tcp", "num-udp", "cps", "kbps", "pps")}
    return {"active": n["num-active"], "max": n["num-max"], "tcp": n["num-tcp"], "udp": n["num-udp"],
            "per_second": n["cps"], "kbps": n["kbps"], "pps": n["pps"]}


def _ha(c, key):
    r = op(c, key, "<show><high-availability><state></state></high-availability></show>").find("./result")
    if r is None or (r.findtext("enabled") or "").lower() != "yes":
        return {"enabled": False}
    return {"enabled": True, "mode": clean(r.findtext("./group/mode"), 32),
            "local": clean(r.findtext("./group/local-info/state"), 32),
            "peer": clean(r.findtext("./group/peer-info/state"), 32),
            "peer_connection": clean(r.findtext("./group/peer-info/conn-status"), 32),
            "sync": clean(r.findtext("./group/running-sync"), 32)}


def _gp_users(c, key):
    r = op(c, key, "<show><global-protect-gateway><current-user></current-user></global-protect-gateway></show>")
    out = []
    for e in r.findall("./result/entry")[:200]:
        out.append({"user": clean(e.findtext("username") or e.findtext("primary-username"), 128),
                    "from": clean(e.findtext("client-ip") or e.findtext("public-ip"), 64),
                    "tunnel_ip": clean(e.findtext("virtual-ip"), 64), "since": clean(e.findtext("login-time"), 40),
                    "computer": clean(e.findtext("computer"), 64), "client": clean(e.findtext("client"), 64)})
    return out


def _ipsec(c, key):
    r = op(c, key, "<show><vpn><flow></flow></vpn></show>")
    out = []
    for e in r.findall(".//IPSec/entry")[:100]:
        out.append({"name": clean(e.findtext("name"), 64), "peer": clean(e.findtext("peerip"), 64),
                    "state": clean(e.findtext("state"), 16)})
    return out


_CPU = re.compile(r"%Cpu\(s\):\s*([\d.]+)\s*us,\s*([\d.]+)\s*sy")
_MEM = re.compile(r"(?:MiB|KiB) Mem\s*:\s*([\d.]+)\s*total,\s*([\d.]+)\s*free,\s*([\d.]+)\s*used")


def _management(c, key):
    text = op(c, key, "<show><system><resources></resources></system></show>").findtext("./result") or ""
    cpu, mem = _CPU.search(text), _MEM.search(text)
    return {"cpu": round(float(cpu.group(1)) + float(cpu.group(2)), 1) if cpu else None,
            "memory": round(float(mem.group(3)) * 100 / float(mem.group(1)), 1)
            if mem and float(mem.group(1)) else None}


def _denied(c, key, offset):
    """Denied sessions of the last hour (up to 1000): top sources, destinations, applications and rules."""
    since = local_text(datetime.now(UTC) - timedelta(hours=1), offset)
    q = f"(receive_time geq '{since}') and (action neq allow)"
    root = call(c, key, {"type": "log", "log-type": "traffic", "nlogs": 1000, "query": q})
    job = root.findtext("./result/job")
    rows = _wait(c, key, job.strip(), tries=20) if job else []

    def top(fn):
        return [{"value": str(v), "count": n} for v, n in Counter(str(fn(r)) for r in rows if fn(r)).most_common(10)]
    return {"sessions": len(rows), "sources": top(lambda r: r.get("src")),
            "source_countries": top(lambda r: r.get("srcloc") if r.get("srcloc") and not any(
                ch.isdigit() for ch in str(r.get("srcloc"))) else None),
            "destinations": top(lambda r: f"{r.get('dst')}:{r.get('dport')}" if r.get("dst") else None),
            "applications": top(lambda r: r.get("app")), "rules": top(lambda r: r.get("rule"))}


def snapshot(c, key: str, offset: int) -> dict:
    return {"at": datetime.now(UTC).isoformat(), "sessions": _try(_sessions, c, key), "ha": _try(_ha, c, key),
            "globalprotect": _try(_gp_users, c, key), "ipsec": _try(_ipsec, c, key),
            "management": _try(_management, c, key), "denied": _try(_denied, c, key, offset)}


def _config(db: Session) -> dict:
    from .. import integrations
    s = integrations.settings(db, NAME)
    sev = str(s.get("min_severity") or "high")
    return {"min_sev": sev if sev in ("critical", "high", "medium") else "high"}


def _connect(db: Session, creds: dict, timeout: float = 30):
    targets = [x for x in lan.wanted(db, NAME) if x in lan.applied(db, NAME)]
    if not targets:
        raise RuntimeError("the firewall does not allow the Palo Alto address yet")
    key = creds.get("api_key") or ""
    if not key:
        raise PermissionError("API key missing")
    last_err: Exception | None = None
    for ip, port in targets:   # the second address is the HA partner
        try:
            c = client(ip, port, creds, timeout)
            return c, key, device_status(c, key), f"{ip}:{port}"
        except (OSError, PinError, PermissionError, RuntimeError, ValueError) as e:
            last_err = e
    raise last_err or RuntimeError("Palo Alto not reachable")


def poll(db: Session, creds: dict) -> dict:
    cfg = _config(db)
    c, key, dev, address = _connect(db, creds)
    offset = _try(device_clock, c, key) or 0
    prev = db.get(ConnectorStatus, NAME)
    cursors = dict(((prev.detail or {}).get("cursors") or {}) if prev else {})
    floor = datetime.now(UTC) - BACKFILL
    new, read, unavailable = 0, 0, []
    for kind in LOG_TYPES:
        try:
            since = max(datetime.fromisoformat(cursors[kind]), floor - timedelta(days=1)) if cursors.get(kind) \
                else floor
        except (TypeError, ValueError):
            since = floor
        try:
            entries = read_logs(c, key, kind, local_text(since, offset))
        except NotAvailable:
            unavailable.append(kind)
            continue
        read += len(entries)
        rows = [r for r in (normalise(kind, e, dev["hostname"], offset, cfg["min_sev"]) for e in entries) if r]
        rows = list({r["external_id"]: r for r in rows}.values())
        ok = [r for r in rows if r["rule_id"] == GP_OK]
        new += lan.store_alerts(db, [r for r in rows if r["rule_id"] != GP_OK])
        db.commit()
        if ok:
            new += lan.store_alerts(db, keep_successes(db, ok))
            db.commit()
        stamps = [t for t in (_ts(e, offset) for e in entries) if t]
        if stamps:
            cursors[kind] = max(stamps).isoformat()
    lan.incidents_after(db, new)
    snap = (prev.detail or {}).get("snapshot") if prev else None
    if not snap or (datetime.now(UTC) - datetime.fromisoformat(snap["at"])).total_seconds() >= SNAPSHOT_EVERY:
        snap = snapshot(c, key, offset)
    if len(unavailable) == len(LOG_TYPES):
        raise RuntimeError("the firewall answered none of the log queries: check the role allows XML API Log")
    return {"new_alerts": new, "logs_read": read, "device": dev, "address": address, "clock_offset": offset,
            "cursors": cursors, "unavailable": unavailable, "snapshot": snap}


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
    if not creds.get("api_key"):
        return False, "Certificate trusted. Now enter the API key and save", extra
    ip, port = targets[0]
    c = client(ip, port, creds, timeout=20)
    key = creds["api_key"]
    try:
        dev = device_status(c, key)
        offset = _try(device_clock, c, key) or 0
        since = local_text(datetime.now(UTC) - timedelta(hours=24), offset)
        counts, missing = {}, []
        for kind in LOG_TYPES:   # one page each: which log types this PAN-OS offers
            try:
                counts[kind] = len(read_logs(c, key, kind, since, pages=1))
            except NotAvailable:
                missing.append(kind)
    except (OSError, PinError, PermissionError, RuntimeError, ValueError) as e:
        return False, str(e)[:480], extra
    tail = f" {msg}." if msg else ""
    seen = ", ".join(f"{k} {v}{'+' if v >= ROWS else ''}" for k, v in counts.items()) or "none"
    gap = f" Not offered by this PAN-OS (skipped): {', '.join(missing)}." if missing else ""
    return (True, (f"Connected to {dev['hostname']} ({dev['model']}, PAN-OS {dev['version']}) read-only. Log entries "
                   f"read from the last 24 hours, before the severity setting is applied: {seen}.{gap}{tail}"),
            {**extra, "device": dev})


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    lan.loop(NAME, poll, connection_test, poll_seconds=60)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
