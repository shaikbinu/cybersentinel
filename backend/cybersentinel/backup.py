# ruff: noqa: E501  (finding text)
"""Backup Security: Veeam Backup & Replication through Wazuh. Read-only.

The Wazuh agent on the Veeam backup server reads the Windows event log "Veeam Backup". The Cyber Sentinel rules on
the Wazuh server (deploy/backup/wazuh/cybersentinel_veeam_rules.xml, rule group `cybersentinel_veeam`, ids
119900-119949) decide which events are kept. The Wazuh connector copies those from level 3, and this module reads the
job, machine, result and user out of each event message. Nothing is sent to the Veeam server for this part, and it
works with every Veeam licence.

Shown: the last result of every job and machine, jobs that stopped running, the configuration backup, restore tests,
and what an attacker does before encrypting: restore points, jobs or repositories deleted, protection switched off,
and malware that Veeam found in a backup.

Optional second source: the Veeam connector (connectors/veeam.py, container cs-veeam) reads the repositories through
the Veeam REST API with a read-only account: free space, and whether immutability is switched on. The event log does
not say either.
"""

import re
from collections import Counter
from datetime import UTC, datetime, timedelta
from statistics import median

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import noise
from .feeds import clean
from .models import Alert, ConnectorStatus, Integration

CONNECTOR = "veeam"
REPO_STALE = timedelta(hours=6)     # repository data older than this is shown, but raises no finding
LOW_SPACE, VERY_LOW_SPACE = 10, 5   # percent free
GROUP = "cybersentinel_veeam"
MIN_LEVEL = 3
MAX_ROWS = 20000
SILENT_HOURS = 48          # no job result at all for this long: the jobs or the event flow have stopped
OVERDUE_FLOOR = timedelta(hours=36)
FINDING_DAYS = 7
TAMPER_DAYS = 3
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

# Wazuh rule id -> (key, label, class). Classes: job, task, config, test, restore (results and records),
# tamper (deleted or switched off), detect (malware), change, access, problem, retention (Veeam's own clean-up of
# restore points older than a job's retention: counted, never shown as tampering)
KINDS: dict[str, tuple[str, str, str]] = {
    "119910": ("job", "Backup job finished", "job"),
    "119911": ("job", "Backup job finished with a warning", "job"),
    "119912": ("job", "Backup job failed", "job"),
    "119913": ("task", "Machine backed up", "task"),
    "119914": ("task", "Machine backup failed", "task"),
    "119915": ("config_backup", "Configuration backup finished", "config"),
    "119916": ("config_backup", "Configuration backup failed", "config"),
    "119917": ("restore_test", "Restore test finished", "test"),
    "119918": ("restore_test", "Restore test failed", "test"),
    "119919": ("restore", "Restore", "restore"),
    "119920": ("job_deleted", "Backup job deleted", "tamper"),
    "119921": ("point_deleted", "Restore point deleted", "tamper"),
    "119922": ("mass_delete", "Many restore points deleted", "tamper"),
    "119923": ("repository_deleted", "Backup repository removed", "tamper"),
    "119924": ("delete_refused", "Refused attempt to delete a backup", "tamper"),
    "119925": ("objects_removed", "Machines removed from a job", "tamper"),
    "119926": ("secret_deleted", "Encryption password or credentials deleted", "tamper"),
    "119927": ("protection_off", "MFA or four-eyes authorization switched off", "tamper"),
    "119928": ("detection_changed", "Malware detection settings changed", "change"),
    "119929": ("malware", "Malware found in a backup", "detect"),
    "119930": ("marked_clean", "Marked as clean by a user", "change"),
    "119931": ("job_changed", "Job settings changed", "change"),
    "119932": ("repository_changed", "Repository settings changed", "change"),
    "119933": ("users_changed", "User, group or role changed", "change"),
    "119934": ("settings_changed", "Backup server settings changed", "change"),
    "119935": ("approval_requested", "Deletion waiting for a second approval", "change"),
    "119936": ("login_fail", "Sign-in refused", "access"),
    "119937": ("mfa_exceeded", "Too many wrong authentication codes", "access"),
    "119938": ("connection_lost", "Repository or proxy connection lost", "problem"),
    "119939": ("licence", "Licence expired, exceeded or removed", "problem"),
    "119940": ("retention", "Restore point removed by Veeam (retention)", "retention"),
    "119941": ("mass_retention", "Unusually many restore points removed by SYSTEM", "tamper"),
}
RETENTION = "119940"
# Alerts stored before rule 119940 existed: every removal, Veeam's own included, was 119921 or 119922.
_WAS_RETENTION = ("119921", "119922")
_BY_SYSTEM = re.compile(r"(?i)\bremoved by user\s+(?:NT AUTHORITY\\)?SYSTEM\W*$")

STEPS = {
    "failed": "Open the Veeam console, Home, Last 24 hours, Failed: read the reason for each job and run Retry. A job that fails every night leaves its machines without a recent restore point.",
    "malware": "Treat the machine as infected until proven otherwise: isolate it, check it with your EDR, and do not restore from the marked restore point. In the Veeam console, Inventory, Malware Detection shows what was found.",
    "tamper": "Check with the person named that this was intended. If nobody recognises it, treat the backup server as compromised: disconnect it from the network, change the passwords of every Veeam administrator and service account, and check that the immutable or offline copy is intact before anything else.",
    "silent": "On the Veeam server check that the Veeam Backup Service runs and that jobs are enabled and scheduled. If jobs did run, check that the Wazuh agent on the Veeam server is connected and still reads the Veeam Backup event log.",
    "overdue": "Veeam console, Home, Jobs: check that the job is enabled and still has a schedule. A disabled job reports no error; it just stops protecting its machines.",
    "config": "Veeam console, main menu, Configuration Backup: check the target repository and run Backup now. Without it the backup server itself cannot be rebuilt quickly.",
    "space": "Veeam console, Backup Infrastructure, Backup Repositories: check what fills the repository. Shorten the retention of the largest jobs, move old backups to another tier, or add space. A full repository makes every job that writes to it fail.",
    "immutable": "Keep at least one copy of the backups where it cannot be deleted for a set time: a hardened Linux repository, object storage with Object Lock, or tape taken offline. Ransomware operators delete backups first; an immutable copy is what makes a restore possible.",
}

_RESULT = re.compile(r"(?i)(?:finished with|result:)\W{0,3}(success|warning|failed|error)")
_JOB = re.compile(r"(?is)^\W*(?P<type>[A-Za-z][A-Za-z ]{0,40}?) job ['\"]?(?P<name>.{1,200}?)['\"]?"
                  r"(?:\s+has)?(?:\s+been)?\s+(?:finished|started|modified|deleted|created)\b")
_TASK = re.compile(r"(?is)^\W*(?:VM |Computer |Object )?['\"]?(?P<name>.{1,200}?)['\"]?\s+task has finished\b")
_FOR_VM = re.compile(r"(?i)\bfor (?:VM |computer |object )?['\"]?(.{1,200}?)['\"]? has been\b")
_USER = re.compile(r"(?i)\bby(?: user)? ['\"]?([\w.@\\$-]{1,80})")
_SEVERITY = {"ERROR": "failed", "WARNING": "warning", "INFORMATION": "success"}


def parse(raw: dict | None) -> dict:
    """What a Veeam event says: event id, message, job type and name, machine, result and user (each may be None).
    Names are data from the Veeam server: shown as text."""
    win = ((raw or {}).get("data") or {}).get("win") or {}
    system, data = win.get("system") or {}, win.get("eventdata") or {}
    message = " ".join(str(system.get("message") or "").split()).strip('"').strip()
    job = _JOB.search(message)
    task = _TASK.search(message)
    m = _RESULT.search(message)
    result = m.group(1).lower().replace("error", "failed") if m else None
    user = next((str(data[k]) for k in ("userName", "UserName", "user") if data.get(k)), None)
    if user is None:
        u = _USER.search(message)
        user = u.group(1).rstrip(".") if u else None
    machine = task.group("name") if task else None
    if machine is None:
        v = _FOR_VM.search(message)
        machine = v.group(1) if v else None
    return {"event_id": clean(system.get("eventID"), 8) or None, "message": message[:600],
            "job": clean(job.group("name"), 120) if job else None,
            "job_type": clean(job.group("type"), 40) if job else None,
            "machine": clean(machine, 120) if machine else None,
            "result": result, "by_severity": _SEVERITY.get(str(system.get("severityValue") or "").upper()),
            "user": clean(user, 80) if user else None}


def receiving(db: Session) -> bool:
    return db.execute(select(Alert.id).where(Alert.source == "wazuh", Alert.rule_groups.any(GROUP))
                      .limit(1)).first() is not None


def _outcome(rule_id: str, p: dict) -> str:
    """success | warning | failed: from the message, else the rule that stored it, else the event's own severity."""
    if p["result"]:
        return p["result"]
    if rule_id in ("119912", "119914", "119916", "119918"):
        return "failed"
    if rule_id == "119911":
        return "warning"
    return p["by_severity"] or "success"


def _track(store: dict, name: str, ts: datetime, outcome: str, **extra) -> None:
    """Rows arrive newest first: the first one seen is the last run."""
    r = store.setdefault(name, {"name": name, **extra, "last_run": ts, "last_result": outcome, "last_success": None,
                                "runs": 0, "failed": 0, "warnings": 0, "_times": []})
    r["runs"] += 1
    r["failed"] += outcome == "failed"
    r["warnings"] += outcome == "warning"
    r["_times"].append(ts)
    if outcome != "failed" and r["last_success"] is None:
        r["last_success"] = ts


def _overdue(times: list[datetime], now: datetime) -> bool:
    """A job that ran regularly and then stopped: nothing for twice its usual interval (at least 36 hours)."""
    if len(times) < 3:
        return False
    gaps = [(a - b) for a, b in zip(times, times[1:], strict=False)]
    return now - times[0] > max(2 * median(gaps), OVERDUE_FLOOR)


def _public(rows: dict) -> list[dict]:
    return [{k: v for k, v in r.items() if not k.startswith("_")} for r in rows.values()]


def repositories(db: Session, now: datetime) -> dict:
    """What the Veeam connector last read: the backup server, and each repository with its free space and whether
    immutability is on (None = this kind of repository does not say). `set_up` is false until the integration has
    an address and an account."""
    integ = Integration.find(db, CONNECTOR)
    st = ConnectorStatus.find(db, CONNECTOR)
    detail = (st.detail or {}) if st else {}
    rows = []
    for r in detail.get("repositories") or []:
        cap, free = r.get("capacity_gb"), r.get("free_gb")
        pct = round(free * 100 / cap, 1) if isinstance(cap, int | float) and isinstance(free, int | float) and cap > 0 else None
        rows.append({"name": clean(r.get("name"), 120) or "Unnamed repository", "type": clean(r.get("type"), 60),
                     "host": clean(r.get("host"), 120) or None, "path": clean(r.get("path"), 200) or None,
                     "capacity_gb": cap, "free_gb": free, "free_percent": pct,
                     "immutable": r.get("immutable"), "immutable_days": r.get("immutable_days"),
                     "online": r.get("online"), "member_of": clean(r.get("member_of"), 120) or None})
    rows.sort(key=lambda r: (r["immutable"] is not False, r["free_percent"] if r["free_percent"] is not None else 101,
                             r["name"].lower()))
    last = st.last_success if st else None
    return {"set_up": bool(integ and integ.secret_fields and (integ.settings or {}).get("address")),
            "enabled": bool(integ and integ.enabled), "last_success": last,
            "error": (st.last_error if st else None) or None,
            "fresh": bool(last and now - last <= REPO_STALE),
            "server": detail.get("server") or None, "skipped": detail.get("skipped") or [], "rows": rows[:200]}


def summary(db: Session, now: datetime, days: int = 7) -> dict:
    since = now - timedelta(days=days)
    rows = db.execute(select(Alert).where(Alert.source == "wazuh", Alert.ts >= since,
                                          Alert.rule_groups.any(GROUP), noise.visible())
                      .order_by(Alert.ts.desc()).limit(MAX_ROWS)).scalars().all()
    jobs: dict[str, dict] = {}
    machines: dict[str, dict] = {}
    servers: dict[str, datetime] = {}
    config: dict | None = None
    tests = {"runs": 0, "failed": 0, "last_run": None, "last_result": None}
    restores = 0
    events: list[dict] = []
    counts: Counter = Counter()
    for a in rows:
        kind = KINDS.get(a.rule_id)
        if kind is None:
            continue
        p = parse(a.raw)
        if a.rule_id in _WAS_RETENTION and _BY_SYSTEM.search(p["message"]):
            kind = KINDS[RETENTION]
        key, label, cls = kind
        outcome = _outcome(a.rule_id, p)
        counts[key] += 1
        if a.agent_name:
            servers.setdefault(a.agent_name, a.ts)
        if cls == "job":
            _track(jobs, p["job"] or "Unnamed job", a.ts, outcome, type=p["job_type"] or "Backup")
        elif cls == "task":
            _track(machines, p["machine"] or "Unnamed machine", a.ts, outcome)
        elif cls == "config":
            if config is None:
                config = {"last_run": a.ts, "last_result": outcome, "last_success": None}
            if outcome != "failed" and config["last_success"] is None:
                config["last_success"] = a.ts
        elif cls == "test":
            tests["runs"] += 1
            tests["failed"] += outcome == "failed"
            if tests["last_run"] is None:
                tests["last_run"], tests["last_result"] = a.ts, outcome
        elif cls == "restore":
            restores += 1
        if cls == "retention":
            continue        # counted in "kinds"; Veeam's own clean-up is neither tampering nor a change
        if cls not in ("job", "task", "config", "test") or outcome == "failed":
            events.append({"id": a.id, "ts": a.ts, "severity": a.severity, "kind": key, "label": label, "class": cls,
                           "server": a.agent_name, "user": p["user"], "subject": p["job"] or p["machine"],
                           "line": p["message"][:400]})
    for j in jobs.values():
        j["overdue"] = j["last_result"] != "failed" and _overdue(j["_times"], now)
    job_rows = sorted(_public(jobs), key=lambda j: (j["last_result"] != "failed", not j["overdue"],
                                                    j["last_result"] != "warning", j["name"].lower()))
    machine_rows = sorted(_public(machines), key=lambda m: (m["last_result"] != "failed", m["name"].lower()))
    last_job = max((j["last_run"] for j in job_rows), default=None)
    silent = bool(job_rows) and last_job is not None and now - last_job > timedelta(hours=SILENT_HOURS)
    seen_ever = bool(rows) or receiving(db)

    def by_class(*cls: str) -> list[dict]:
        return [e for e in events if e["class"] in cls]

    return {
        "days": days, "receiving": seen_ever, "truncated": len(rows) >= MAX_ROWS,
        "servers": [{"name": n, "last": t} for n, t in sorted(servers.items())],
        "kpis": {"jobs": len(job_rows), "jobs_failed": sum(1 for j in job_rows if j["last_result"] == "failed"),
                 "jobs_warning": sum(1 for j in job_rows if j["last_result"] == "warning"),
                 "jobs_overdue": sum(1 for j in job_rows if j["overdue"]),
                 "machines": len(machine_rows),
                 "machines_failed": sum(1 for m in machine_rows if m["last_result"] == "failed"),
                 "tamper": len(by_class("tamper")), "malware": len(by_class("detect")), "restores": restores},
        "last_job": last_job, "silent": silent, "silent_hours": SILENT_HOURS,
        "jobs": job_rows[:200], "machines": machine_rows[:300],
        "config_backup": config, "restore_tests": tests,
        "tamper": by_class("tamper", "detect")[:60], "changes": by_class("change", "access", "problem", "restore")[:80],
        "failures": by_class("job", "task", "config", "test")[:60],
        "kinds": [{"key": k, "count": n} for k, n in counts.most_common()],
        "repositories": repositories(db, now),
    }


def _repository_findings(db: Session, now: datetime, base: dict) -> list[dict]:
    """BK-07 a repository nearly full, BK-08 no repository with immutability. Only from data read in the last hours."""
    rep = repositories(db, now)
    if not (rep["enabled"] and rep["fresh"] and rep["rows"]):
        return []
    out: list[dict] = []
    seen = rep["last_success"].isoformat()
    low = [r for r in rep["rows"] if r["free_percent"] is not None and r["free_percent"] < LOW_SPACE]
    if low:
        worst = min(r["free_percent"] for r in low)
        names = ", ".join(f"{r['name']} ({r['free_percent']:g}% free)" for r in low[:8])
        out.append({**base, "code": "BK-07", "severity": "high" if worst < VERY_LOW_SPACE else "medium",
                    "subject": f"{len(low)} repository(ies)",
                    "title": clean(f"{len(low)} backup repository(ies) nearly full: {names}", 300),
                    "steps": STEPS["space"], "seen": seen})
    known = [r for r in rep["rows"] if r["immutable"] is not None]
    if known and not any(r["immutable"] for r in known):
        out.append({**base, "code": "BK-08", "severity": "medium", "subject": f"{len(known)} repository(ies)",
                    "title": "No backup repository has immutability switched on (tape and other offline copies are not counted here)",
                    "steps": STEPS["immutable"], "seen": seen})
    return out


def findings(db: Session, now: datetime | None = None) -> list[dict]:
    """BK- findings for the Alerts page: failed and stopped jobs, malware in backups, deletions and protection
    switched off, a silent backup server, and (with the Veeam connector) full or unprotected repositories."""
    now = now or datetime.now(UTC)
    base = {"category": "Backup", "source": "Veeam", "link": "/backup"}
    out: list[dict] = _repository_findings(db, now, base)
    if not receiving(db):
        return out
    s = summary(db, now, FINDING_DAYS)
    failed = [j for j in s["jobs"] if j["last_result"] == "failed"]
    if failed:
        names = ", ".join(j["name"] for j in failed[:8])
        out.append({**base, "code": "BK-01", "severity": "high", "subject": f"{len(failed)} job(s)",
                    "title": clean(f"{len(failed)} backup job(s) failed on their last run: {names}", 300),
                    "steps": STEPS["failed"], "seen": max(j["last_run"] for j in failed).isoformat()})
    for e in [e for e in s["tamper"] if e["class"] == "detect"][:10]:
        out.append({**base, "code": "BK-02", "severity": "critical", "subject": clean(e["subject"] or e["server"] or "Veeam", 120),
                    "title": clean(f"Veeam found malware activity in a backup: {e['line']}", 300),
                    "steps": STEPS["malware"], "seen": e["ts"].isoformat()})
    recent = [e for e in s["tamper"] if e["class"] == "tamper" and now - e["ts"] <= timedelta(days=TAMPER_DAYS)]
    groups: dict[str, list[dict]] = {}
    for e in recent:
        groups.setdefault(e["label"], []).append(e)
    for label, items in groups.items():
        who = sorted({e["user"] for e in items if e["user"]})
        sev = max((e["severity"] for e in items), key=lambda x: SEV_RANK.get(x, 0))
        out.append({**base, "code": "BK-03", "severity": sev if sev in ("critical", "high") else "high",
                    "subject": clean(", ".join(who[:3]) or items[0]["server"] or "Veeam", 120),
                    "title": clean(f"Veeam: {label.lower()}" + (f" ({len(items)} times)" if len(items) > 1 else "")
                                   + (f": {items[0]['line']}" if len(items) == 1 else ""), 300),
                    "steps": STEPS["tamper"], "seen": items[0]["ts"].isoformat()})
    if s["silent"]:
        out.append({**base, "code": "BK-04", "severity": "high", "subject": "Veeam",
                    "title": f"No backup job has reported a result for more than {SILENT_HOURS} hours",
                    "steps": STEPS["silent"], "seen": s["last_job"].isoformat()})
    overdue = [j for j in s["jobs"] if j["overdue"]]
    if overdue and not s["silent"]:
        names = ", ".join(j["name"] for j in overdue[:8])
        out.append({**base, "code": "BK-05", "severity": "medium", "subject": f"{len(overdue)} job(s)",
                    "title": clean(f"{len(overdue)} backup job(s) stopped running on their usual schedule: {names}", 300),
                    "steps": STEPS["overdue"], "seen": max(j["last_run"] for j in overdue).isoformat()})
    cfg = s["config_backup"]
    if cfg and cfg["last_result"] == "failed":
        out.append({**base, "code": "BK-06", "severity": "medium", "subject": "Configuration backup",
                    "title": "The backup of the Veeam server's own configuration failed on its last run",
                    "steps": STEPS["config"], "seen": cfg["last_run"].isoformat()})
    return out
