"""Switches (Huawei VRP, HPE Comware, HP / Aruba ProCurve, Aruba CX) through Wazuh. Read-only.

The switches send syslog to the Wazuh server; the Cyber Sentinel rules there
(deploy/switches/wazuh/cybersentinel_switch_rules.xml, rule group `cybersentinel_switch`, ids 119850-119899) decide
which lines are events. The Wazuh connector copies those events from level 3, and this module reads the details out
of the syslog line: which switch, who, from where, which port, which command. Nothing is sent to any switch.
"""

import re
from collections import Counter
from datetime import datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import noise
from .models import Alert

GROUP = "cybersentinel_switch"
MIN_LEVEL = 3
MAX_ROWS = 20000
SYSTEM_USER = "_system_"   # Huawei's name for commands the switch runs itself (scheduled tasks, scripts)

# Wazuh rule id -> (key, label, class). Classes: problem (needs a look), access (who did what), port (link state)
KINDS: dict[str, tuple[str, str, str]] = {
    "119880": ("loop", "Loop or broadcast storm", "problem"),
    "119881": ("stp_guard", "Spanning-tree protection", "problem"),
    "119883": ("mac_flap", "MAC address flapping", "problem"),
    "119884": ("port_security", "Port security violation", "problem"),
    "119885": ("l2_attack", "ARP or DHCP attack protection", "problem"),
    "119886": ("hardware", "Hardware problem", "problem"),
    "119888": ("account", "Local account changed", "problem"),
    "119862": ("brute_force", "Many failed logins", "problem"),
    "119866": ("snmp_fail", "SNMP with wrong credentials", "access"),
    "119861": ("login_fail", "Login failed", "access"),
    "119860": ("login", "Administrator signed in", "access"),
    "119864": ("command", "Command entered", "access"),
    "119865": ("config", "Configuration changed or saved", "access"),
    "119887": ("restart", "Restarted", "problem"),
    "119882": ("stp_change", "Spanning-tree topology change", "port"),
    "119870": ("port_down", "Port down", "port"),
    "119871": ("port_up", "Port up", "port"),
}

_IP = r"(\d{1,3}(?:\.\d{1,3}){3})"
_VRP = re.compile(r"(\S+)\s+%%(\d\d)[A-Za-z0-9_-]+/\d/")
_CX = re.compile(r"^(?:<\d+>)?1\s+\S+\s+(\S+)\s+.*Event\|\d+\|LOG_[A-Z]+\|", re.S)
_PROCURVE = re.compile(r"\s\d{5}\s[A-Za-z0-9-]+:\s")
_USERS = (re.compile(r"(?i)\buser(?:\s?name)?\s*[=:]\s*\"?([\w.@\\-]{1,64})"),
          re.compile(r"(?i)\buser\s+'([^']{1,64})'"),
          re.compile(r"(?i)\buser\s+\"?([\w.@\\-]{1,64})\"?\s+(?:logged|login|failed|is trying|\(IP)"),
          re.compile(r"(?i)(?::\s+|\|)([\w.@\\-]{1,64}) (?:logged in|failed to log ?in|failed to login)"))
_FROM = (re.compile(r"(?i)\bip(?:\s?addr(?:ess)?)?\s*[=:]\s*" + _IP), re.compile(r"(?i)\bfrom\s+" + _IP),
         re.compile(r"(?i)\bSSH from " + _IP))
_PORT = (re.compile(r"(?i)\b((?:XGigabitEthernet|GigabitEthernet|Ten-GigabitEthernet|Twenty-FiveGigE|FortyGigE|"
                    r"HundredGigE|Eth-Trunk|Bridge-Aggregation|M-GigabitEthernet|MEth|100GE|40GE|25GE|10GE|XGE|GE|"
                    r"Ethernet)\s?\d+(?:/\d+){0,3})"),
         re.compile(r"(?i)\binterface\s+(\d+/\d+/\d+|lag\s?\d+)"), re.compile(r"(?i)\bport\s+([A-Za-z]?\d+(?:/\d+)*)"))
_CMD = (re.compile(r"(?i)\bcommand\s*=\s*\"?(.+?)\"?\s*[,)]?\s*$"), re.compile(r"(?i)\bcommand is\s+(.+?)\s*$"))
_HOST = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$")


def _first(patterns, text: str) -> str | None:
    for p in patterns:
        m = p.search(text)
        if m:
            return m.group(1).strip()
    return None


def vendor(line: str) -> tuple[str, str | None]:
    """(vendor label, host name in the line or None)."""
    m = _VRP.search(line)
    if m:
        host = m.group(1) if _HOST.match(m.group(1)) and not m.group(1).replace(":", "").replace("+", "").isdigit() \
            else None
        return ("HPE Comware" if m.group(2) == "10" else "Huawei"), host
    m = _CX.search(line)
    if m:
        return "Aruba CX", (m.group(1) if _HOST.match(m.group(1)) else None)
    if "Event|" in line and "|LOG_" in line:
        return "Aruba CX", None
    if _PROCURVE.search(line):
        return "HP / Aruba", None
    return "Switch", None


def parse(line: str | None) -> dict:
    """What a switch syslog line says: vendor, host name, user, source address, port and command (each may be None).
    User names and commands are data from the switch: shown as text, never used in a title."""
    line = (line or "")[:4000]
    v, host = vendor(line)
    return {"vendor": v, "host": host, "user": _first(_USERS, line), "from": _first(_FROM, line),
            "port": _first(_PORT, line), "command": (_first(_CMD, line) or "")[:300] or None}


def device_name(line: str | None, location: str | None) -> str | None:
    """Name shown for the switch: the host name in its syslog line, else the address Wazuh received the line from."""
    host = vendor((line or "")[:4000])[1]
    loc = (location or "").strip()
    return host or (loc if re.fullmatch(_IP, loc) or _HOST.match(loc) else None)


def is_switch(groups: list[str] | None) -> bool:
    return GROUP in (groups or [])


def summary(db: Session, now: datetime, hours: int = 24) -> dict:
    since = now - timedelta(hours=hours)
    rows = db.execute(select(Alert).where(Alert.source == "wazuh", Alert.ts >= since,
                                          Alert.rule_groups.any(GROUP), noise.visible())
                      .order_by(Alert.ts.desc()).limit(MAX_ROWS)).scalars().all()
    devices: dict[str, dict] = {}
    events, flaps = [], Counter()
    counts: Counter = Counter()
    for a in rows:
        kind = KINDS.get(a.rule_id)
        if kind is None:
            continue
        key, label, cls = kind
        raw = a.raw or {}
        p = parse(raw.get("full_log"))
        name = a.agent_name or "unknown"
        d = devices.setdefault(name, {"name": name, "address": a.agent_ip or None, "vendor": p["vendor"],
                                      "last": a.ts, "events": 0, "problems": 0, "logins": 0, "failed_logins": 0,
                                      "changes": 0, "port_down": 0})
        if d["vendor"] == "Switch":
            d["vendor"] = p["vendor"]
        if key == "command" and p["user"] == SYSTEM_USER:
            continue    # the switch's own scheduled task, not a person (Wazuh rule 119863 drops new ones)
        d["events"] += 1
        d["problems"] += cls == "problem"
        d["logins"] += key == "login"
        d["failed_logins"] += key in ("login_fail", "brute_force", "snmp_fail")
        d["changes"] += key in ("config", "account")
        d["port_down"] += key == "port_down"
        counts[key] += 1
        if key == "port_down" and p["port"]:
            flaps[(name, p["port"])] += 1
        events.append({"id": a.id, "ts": a.ts, "severity": a.severity, "level": a.level, "kind": key, "label": label,
                       "class": cls, "device": name, "user": p["user"], "from": p["from"], "port": p["port"],
                       "command": p["command"], "line": str(raw.get("full_log") or "")[:400]})
    seen_ever = bool(rows) or db.execute(select(Alert.id).where(
        Alert.source == "wazuh", Alert.rule_groups.any(GROUP)).limit(1)).first() is not None
    problems = [e for e in events if e["class"] == "problem"]
    access = [e for e in events if e["class"] == "access"]
    return {
        "hours": hours, "receiving": seen_ever, "truncated": len(rows) >= MAX_ROWS,
        "kpis": {"switches": len(devices), "problems": len(problems),
                 "failed_logins": counts["login_fail"] + counts["snmp_fail"],
                 "changes": counts["config"] + counts["account"], "port_down": counts["port_down"]},
        "devices": sorted(devices.values(), key=lambda d: (-d["problems"], -d["failed_logins"], d["name"])),
        "kinds": [{"key": k, "label": label, "class": cls, "count": counts[k]}
                  for k, label, cls in KINDS.values() if counts[k]],
        "problems": problems[:50], "access": access[:60],
        "flapping": [{"device": dev, "port": port, "count": n} for (dev, port), n in flaps.most_common(10) if n >= 3],
    }
