"""What an alert actually recorded, in plain words.

An alert row keeps the whole source event in `raw`, but the incident page and the AI used to see only the rule name.
This module reads `raw` and gives, for one alert:

- event:   which event it was ("Sysmon event 1: a program was started");
- fields:  the facts of that event, labelled (program, command line, the program that started it, account, address);
- message: the start of the original log message;
- why:     why the rule fired, and what the rule does not tell;
- checks:  fixed checks on those facts, each pointing to an attack ("for"), away from one ("against") or neither.

Everything here is read-only and deterministic: no model is asked. Values come from logs and may be written by an
attacker, so they are cut to size and shown as text only.

It also keeps what people decided before: how earlier incidents of the same detection on the same subject were
closed (true positive, benign, false positive), for the page and for the AI.
"""

import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Alert, Incident

MAX_VALUE = 300
MAX_COMMAND = 600
MAX_MESSAGE = 600
MAX_FIELDS = 16

# How an analyst closes an incident: the decision, the status it gives, and what it means.
DISPOSITIONS = {
    "true_positive": ("resolved", "True positive", "a real attack or a real breach of policy"),
    "benign": ("resolved", "Benign", "real activity, but expected or authorised"),
    "false_positive": ("false_positive", "False positive", "the detection is wrong about what happened"),
}

SOURCES = {"wazuh": "Wazuh", "sentinelone": "SentinelOne", "fortigate": "FortiGate", "paloalto": "Palo Alto",
           "clear_ndr": "Clear NDR", "m365": "Microsoft 365"}

SYSMON_EVENTS = {
    "1": "a program was started", "2": "a program changed a file's creation time",
    "3": "a program made a network connection", "5": "a program ended", "6": "a driver was loaded",
    "7": "a program loaded a library", "8": "a program started a thread inside another program",
    "9": "a program read a disk directly", "10": "a program opened another program's memory",
    "11": "a file was created", "12": "a registry key or value was created or deleted",
    "13": "a registry value was set", "14": "a registry key or value was renamed",
    "15": "a file stream was created", "17": "a named pipe was created", "18": "a named pipe was connected",
    "22": "a DNS name was looked up", "23": "a file was deleted", "25": "a program's image was tampered with",
    "26": "a file was deleted",
}
WINDOWS_EVENTS = {
    "1102": "the security log was cleared", "4624": "an account logged on", "4625": "a logon failed",
    "4634": "an account logged off", "4648": "a logon used explicitly given credentials",
    "4672": "an account logged on with administrator privileges", "4688": "a program was started",
    "4697": "a service was installed", "4698": "a scheduled task was created",
    "4720": "a user account was created", "4722": "a user account was enabled",
    "4723": "an account tried to change its password", "4724": "a password was reset by someone else",
    "4725": "a user account was disabled", "4726": "a user account was deleted",
    "4728": "a member was added to a global security group", "4732": "a member was added to a local security group",
    "4738": "a user account was changed", "4740": "a user account was locked out",
    "4756": "a member was added to a universal security group",
    "4768": "a Kerberos sign-in ticket was requested", "4769": "a Kerberos service ticket was requested",
    "4771": "Kerberos pre-authentication failed", "4776": "a password was checked over NTLM",
    "7045": "a service was installed",
}
LOGON_TYPES = {
    "2": "at the keyboard", "3": "over the network (file share, remote management)", "4": "scheduled task",
    "5": "service start", "7": "screen unlock", "8": "over the network with a clear-text password",
    "9": "run as other credentials", "10": "Remote Desktop", "11": "at the keyboard with cached credentials",
}
LOGON_STATUS = {
    "0xc0000064": "the account does not exist", "0xc000006a": "wrong password",
    "0xc000006d": "bad user name or password", "0xc000006e": "account restriction",
    "0xc000006f": "outside the allowed hours", "0xc0000070": "not allowed from this computer",
    "0xc0000071": "the password has expired", "0xc0000072": "the account is disabled",
    "0xc0000133": "the clocks differ too much", "0xc000015b": "this kind of logon is not granted",
    "0xc0000193": "the account has expired", "0xc0000224": "the password must be changed first",
    "0xc0000234": "the account is locked out",
}

# Windows event data, in the order an analyst reads it. Wazuh stores the names with a lower-case first letter.
_WIN_FIELDS = (
    ("image", "Program"), ("commandLine", "Command line"), ("user", "Run as"), ("parentImage", "Started by"),
    ("parentCommandLine", "Command line of the starting program"), ("parentUser", "Starting program ran as"),
    ("integrityLevel", "Integrity level"), ("currentDirectory", "Working folder"),
    ("originalFileName", "Name inside the file"), ("hashes", "SHA256"),
    ("sourceImage", "Source program"), ("targetImage", "Target program"), ("grantedAccess", "Access asked for"),
    ("targetFilename", "File"), ("targetObject", "Registry key"), ("details", "Value written"),
    ("imageLoaded", "Library loaded"), ("signed", "Signed"), ("signature", "Signed by"),
    ("queryName", "DNS name"), ("destinationIp", "Destination address"), ("destinationPort", "Destination port"),
    ("destinationHostname", "Destination name"), ("sourceIp", "Source address"),
    ("targetUserName", "Account"), ("targetDomainName", "Domain"), ("subjectUserName", "Done by"),
    ("ipAddress", "From address"), ("workstationName", "From computer"), ("logonType", "Kind of logon"),
    ("logonProcessName", "Logon process"), ("authenticationPackageName", "Authentication"),
    ("status", "Result"), ("subStatus", "Detail"), ("processName", "Process"),
    ("newProcessName", "Program"), ("parentProcessName", "Started by"), ("serviceName", "Service"),
    ("serviceFileName", "Service program"), ("imagePath", "Service program"), ("memberName", "Member"),
    ("taskName", "Task"), ("ruleName", "Sysmon rule"),
)
_COMMANDS = {"commandLine", "parentCommandLine"}
_PATHS = {"image", "parentImage", "sourceImage", "targetImage", "imageLoaded", "targetFilename", "currentDirectory",
          "processName", "newProcessName", "parentProcessName", "serviceFileName", "imagePath"}

# Windows' own programs and the folder each lives in: the same name from another folder is a common disguise.
_SYSTEM32 = ("\\windows\\system32\\", "\\windows\\syswow64\\")
_HOME = {
    "explorer.exe": ("\\windows\\",), "svchost.exe": _SYSTEM32, "lsass.exe": _SYSTEM32, "services.exe": _SYSTEM32,
    "winlogon.exe": _SYSTEM32, "csrss.exe": _SYSTEM32, "smss.exe": _SYSTEM32, "wininit.exe": _SYSTEM32,
    "taskhostw.exe": _SYSTEM32, "dllhost.exe": _SYSTEM32, "conhost.exe": _SYSTEM32, "rundll32.exe": _SYSTEM32,
    "regsvr32.exe": _SYSTEM32, "spoolsv.exe": _SYSTEM32, "userinit.exe": _SYSTEM32,
}
# The programs that normally start each of these.
_PARENTS = {
    "explorer.exe": ("userinit.exe", "winlogon.exe", "explorer.exe", "svchost.exe", "sihost.exe"),
    "svchost.exe": ("services.exe",), "lsass.exe": ("wininit.exe",), "services.exe": ("wininit.exe",),
    "winlogon.exe": ("smss.exe",), "csrss.exe": ("smss.exe",), "spoolsv.exe": ("services.exe",),
    "userinit.exe": ("winlogon.exe",),
}
_DOCUMENT_PROGRAMS = ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe", "acrord32.exe",
                      "acrobat.exe", "mshta.exe", "wscript.exe", "cscript.exe")
_SHELLS = ("cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe",
           "regsvr32.exe", "certutil.exe", "bitsadmin.exe")
_DROP_FOLDERS = ("\\appdata\\local\\temp\\", "\\windows\\temp\\", "\\users\\public\\", "\\programdata\\",
                 "\\$recycle.bin\\", "\\perflogs\\")
_HIDDEN_COMMAND = re.compile(r"-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}|frombase64string|downloadstring|"
                             r"downloadfile|invoke-expression|\biex\b|-w(indowstyle)?\s+hidden", re.IGNORECASE)
_SUSPICIOUS_PROCESS = "Sysmon - Suspicious Process - "


def _text(v, limit: int = MAX_VALUE) -> str:
    s = " ".join(str(v).split()) if v is not None else ""
    return s if len(s) <= limit else s[:limit - 1] + "…"


def _path(v) -> str:
    s = str(v or "").strip()
    return "" if s == "-" else s.replace("\\\\", "\\")


def _name(path: str) -> str:
    return path.replace("/", "\\").rsplit("\\", 1)[-1].lower()


def _win(a: Alert) -> tuple[dict, dict]:
    raw = a.raw if isinstance(a.raw, dict) else {}
    data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
    win = data.get("win") if isinstance(data.get("win"), dict) else {}
    ev = win.get("eventdata") if isinstance(win.get("eventdata"), dict) else {}
    system = win.get("system") if isinstance(win.get("system"), dict) else {}
    return ev, system


def _is_sysmon(system: dict) -> bool:
    return "sysmon" in f"{system.get('providerName', '')} {system.get('channel', '')}".lower()


def _event(system: dict) -> str | None:
    eid = str(system.get("eventID") or "").strip()
    if not eid:
        return None
    if _is_sysmon(system):
        return f"Sysmon event {eid}: {SYSMON_EVENTS.get(eid, 'see the fields below')}"
    return f"Windows event {eid}: {WINDOWS_EVENTS.get(eid, 'see the fields below')}"


def _win_value(key: str, ev: dict) -> str:
    v = ev.get(key)
    if v is None or str(v).strip() in ("", "-"):
        return ""
    if key == "hashes":
        m = re.search(r"SHA256=([0-9A-Fa-f]{64})", str(v))
        return m.group(1).lower() if m else ""
    if key == "logonType":
        return f"{_text(v, 8)}: {LOGON_TYPES[str(v).strip()]}" if str(v).strip() in LOGON_TYPES else _text(v, 8)
    if key in ("status", "subStatus"):
        code = str(v).strip().lower()
        return f"{code}: {LOGON_STATUS[code]}" if code in LOGON_STATUS else ("" if code in ("0x0", "0") else code)
    if key in _PATHS or key in _COMMANDS:
        return _text(_path(v), MAX_COMMAND if key in _COMMANDS else MAX_VALUE)
    return _text(v)


def _flat(d: dict, prefix: str = "", out: list | None = None) -> list[tuple[str, str]]:
    """Scalar values of a nested dict as (dotted name, text), in order."""
    out = [] if out is None else out
    for k, v in d.items():
        if len(out) >= 40:
            break
        name = f"{prefix}{k}"
        if isinstance(v, dict):
            _flat(v, f"{name}.", out)
        elif v is not None and not isinstance(v, list) and str(v).strip() not in ("", "-"):
            out.append((name, _text(v)))
    return out


def _fields(a: Alert) -> list[dict]:
    ev, _ = _win(a)
    raw = a.raw if isinstance(a.raw, dict) else {}
    rows: list[tuple[str, str]] = []
    if ev:
        seen = set()
        for key, label in _WIN_FIELDS:
            value = _win_value(key, ev)
            if value and label not in seen:
                seen.add(label)
                rows.append((label, value))
    elif a.source == "wazuh":
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        rows = _flat({k: v for k, v in data.items() if k != "win"})
    else:
        rows = _flat({k: v for k, v in raw.items() if k not in ("raw", "message")})
    return [{"label": _text(label, 60), "value": value} for label, value in rows[:MAX_FIELDS]]


def _message(a: Alert) -> str | None:
    _, system = _win(a)
    raw = a.raw if isinstance(a.raw, dict) else {}
    text = system.get("message") or raw.get("full_log") or raw.get("message")
    text = _text(str(text).strip('"'), MAX_MESSAGE) if isinstance(text, str) else ""
    return text or None


def _why(a: Alert) -> list[str]:
    raw = a.raw if isinstance(a.raw, dict) else {}
    rule = raw.get("rule") if isinstance(raw.get("rule"), dict) else {}
    label = SOURCES.get(a.source, a.source)
    out = [f"{label} rule {a.rule_id} matched this event: \"{_text(a.rule_description, 200)}\" (level {a.level})."]
    if rule.get("frequency") and rule.get("timeframe"):
        out.append(f"It is a repetition rule: {_text(rule['frequency'], 8)} matching events within "
                   f"{_text(rule['timeframe'], 8)} seconds.")
    if str(a.rule_description or "").startswith(_SUSPICIOUS_PROCESS):
        out.append("This is a stock Wazuh rule that goes by the program's name (and, for some programs, by which "
                   "program started it). It does not look at what the program did, so it also fires on ordinary "
                   "use: judge it by the command line and the starting program below.")
    if a.mitre_ids:
        out.append(f"ATT&CK {', '.join(a.mitre_ids[:5])} is the fixed label of the rule: what it is meant to catch, "
                   "not something seen in this event.")
    if a.source == "wazuh" and not (raw.get("data") or raw.get("full_log")):
        out.append("This alert carries no event details (none were sent, or they were too large to keep); look "
                   "the event up in Wazuh by time and rule.")
    return out


def _check(weight: str, text: str) -> dict:
    return {"weight": weight, "text": text}


def _process_checks(ev: dict) -> list[dict]:
    """Fixed checks on a started program: where it runs from, what started it, how it was called, as whom."""
    image = _path(ev.get("image") or ev.get("newProcessName"))
    if not image:
        return []
    out: list[dict] = []
    name, where = _name(image), image.lower()
    parent = _name(_path(ev.get("parentImage") or ev.get("parentProcessName")))
    command = _path(ev.get("commandLine"))
    user = str(ev.get("user") or "").lower()
    if name in _HOME:
        if any(folder in where for folder in _HOME[name]):
            out.append(_check("against", f"{name} ran from its own Windows folder ({_text(image, 120)})."))
        else:
            out.append(_check("for", f"{name} is the name of a Windows program, but this one ran from "
                                     f"{_text(image, 120)}: a borrowed system name is a common disguise."))
    if any(folder in where for folder in _DROP_FOLDERS):
        out.append(_check("for", f"The program ran from a folder that malware often uses ({_text(image, 120)})."))
    if parent and name in _PARENTS:
        if parent in _PARENTS[name]:
            out.append(_check("against", f"It was started by {parent}, which normally starts {name}."))
        else:
            out.append(_check("for", f"It was started by {parent}, which does not normally start {name}."))
    if parent in _DOCUMENT_PROGRAMS and name in _SHELLS:
        out.append(_check("for", f"A document or script program ({parent}) started {name}: the usual first step "
                                 "of a malicious document."))
    if command and _HIDDEN_COMMAND.search(command):
        out.append(_check("for", "The command line hides or downloads what it runs (encoded, hidden window or "
                                 "download-and-run)."))
    if name == "explorer.exe" and "/factory," in command.lower():
        out.append(_check("against", "The command line is the form Windows itself uses to open a folder window."))
    if name == "explorer.exe" and ("system" in user.rsplit("\\", 1)[-1] or
                                   str(ev.get("integrityLevel") or "").lower() == "system"):
        out.append(_check("for", "explorer.exe ran as SYSTEM; it normally runs as the person logged on."))
    if not parent and not command:
        out.append(_check("neutral", "The event names neither the starting program nor the command line."))
    return out


def _logon_checks(ev: dict, system: dict) -> list[dict]:
    if str(system.get("eventID") or "") not in ("4625", "4771", "4776"):
        return []
    out: list[dict] = []
    why = LOGON_STATUS.get(str(ev.get("subStatus") or ev.get("status") or "").strip().lower())
    if why in ("the account does not exist",):
        out.append(_check("for", "The account does not exist: someone or something is trying names."))
    elif why in ("the password has expired", "the account is disabled", "the account has expired",
                 "the account is locked out", "outside the allowed hours"):
        out.append(_check("against", f"The logon failed because {why}, which is usually a stale saved password "
                                     "or service, not guessing."))
    account = str(ev.get("targetUserName") or "")
    if account.endswith("$"):
        out.append(_check("against", f"{_text(account, 80)} is a computer account, not a person."))
    source = str(ev.get("ipAddress") or "").strip()
    if source in ("", "-", "127.0.0.1", "::1"):
        out.append(_check("neutral", "The event gives no remote address: the attempt came from the computer itself "
                                     "(a service, a task or a mapped drive)."))
    return out


def checks(a: Alert) -> list[dict]:
    ev, system = _win(a)
    if not ev:
        return []
    out = _logon_checks(ev, system)
    if ev.get("image") or ev.get("newProcessName"):
        out += _process_checks(ev)
    return out[:8]


def describe(a: Alert) -> dict:
    """Everything the incident page shows under one alert."""
    _, system = _win(a)
    return {"event": _event(system), "fields": _fields(a), "message": _message(a), "why": _why(a),
            "checks": checks(a)}


_WEIGHT = {"for": "points to an attack", "against": "points away from an attack", "neutral": "note"}


def brief(a: Alert) -> dict | None:
    """The same facts for the AI: short, and None when the event recorded nothing beyond the rule."""
    d = describe(a)
    if not d["fields"] and not d["message"]:
        return None
    out: dict = {}
    if d["event"]:
        out["event"] = d["event"]
    out["fields"] = {f["label"]: f["value"][:400] for f in d["fields"][:12]}
    if not d["fields"] and d["message"]:
        out["log_message"] = d["message"][:400]
    if d["checks"]:
        out["fixed_checks"] = [f"{_WEIGHT[c['weight']]}: {c['text']}" for c in d["checks"]]
    return out


def earlier_decisions(db: Session, inc: Incident, limit: int = 5) -> list[dict]:
    """How earlier incidents of the same detection on the same subject were closed, newest first."""
    if not inc.dedup_key:
        return []
    rows = db.execute(select(Incident).where(
        Incident.dedup_key == inc.dedup_key, Incident.id != inc.id, Incident.closed_at.is_not(None),
        Incident.status.in_(("resolved", "false_positive"))).order_by(Incident.closed_at.desc()).limit(limit)
        .execution_options(populate_existing=True)).scalars().all()      # as stored now, not as remembered
    return [{"id": r.id, "closed_at": r.closed_at, "status": r.status,
             "decision": r.disposition or ("false_positive" if r.status == "false_positive" else None),
             "by": r.disposition_by, "reason": (r.resolution or "")[:300]} for r in rows]
