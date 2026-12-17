# ruff: noqa: E501  (technique table)
"""Security Validation: a read-only MITRE ATT&CK coverage map.

For a curated set of the techniques most used against organisations like ours, it shows whether Cyber Sentinel can
see them, from what is already here. Nothing is simulated or run on any system:
  detected   alerts tagged with the technique (or one of its sub-techniques) in the last 90 days,
  covered    a source that can see it is connected and delivering, but nothing has fired: visibility, not proof,
  blind      no connected source can see it.
Each technique also lists the Threat Hunting hunts that look for it.
"""

from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from .models import Alert, ConnectorStatus

WINDOW = timedelta(days=90)
FRESH = timedelta(days=1)
SOURCES = {"wazuh": "Wazuh", "sysmon": "Sysmon", "sentinelone": "SentinelOne", "clear_ndr": "Clear NDR",
           "fortigate": "FortiGate", "paloalto": "Palo Alto", "m365": "Microsoft 365", "active_directory": "Active Directory"}
TACTICS = ("Initial Access", "Execution", "Persistence", "Privilege Escalation", "Defense Evasion", "Credential Access",
           "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact")

# (id, name, tactic, sources that can see it)
TECHNIQUES: tuple[tuple[str, str, str, tuple[str, ...]], ...] = (
    ("T1566", "Phishing", "Initial Access", ("m365", "fortigate", "paloalto", "sentinelone")),
    ("T1190", "Exploit public-facing application", "Initial Access", ("fortigate", "paloalto", "clear_ndr", "wazuh")),
    ("T1133", "External remote services", "Initial Access", ("fortigate", "paloalto", "m365")),
    ("T1078", "Valid accounts", "Initial Access", ("m365", "active_directory", "wazuh")),
    ("T1059", "Command and scripting interpreter", "Execution", ("sysmon", "sentinelone", "wazuh")),
    ("T1059.001", "PowerShell", "Execution", ("sysmon", "sentinelone")),
    ("T1204", "User execution", "Execution", ("sentinelone", "sysmon")),
    ("T1047", "Windows Management Instrumentation", "Execution", ("sysmon", "sentinelone")),
    ("T1547", "Boot or logon autostart (run keys)", "Persistence", ("sysmon", "sentinelone", "wazuh")),
    ("T1053", "Scheduled task", "Persistence", ("sysmon", "sentinelone", "wazuh")),
    ("T1543", "Create or modify system service", "Persistence", ("sysmon", "wazuh")),
    ("T1136", "Create account", "Persistence", ("wazuh", "active_directory", "m365")),
    ("T1098", "Account manipulation", "Persistence", ("wazuh", "m365", "active_directory")),
    ("T1068", "Exploitation for privilege escalation", "Privilege Escalation", ("sentinelone", "wazuh")),
    ("T1548", "Abuse elevation control (UAC bypass)", "Privilege Escalation", ("sysmon", "sentinelone")),
    ("T1562", "Impair defenses", "Defense Evasion", ("sentinelone", "wazuh", "sysmon")),
    ("T1070", "Indicator removal (log clearing)", "Defense Evasion", ("wazuh", "sysmon")),
    ("T1027", "Obfuscated files or information", "Defense Evasion", ("sentinelone", "sysmon")),
    ("T1218", "System binary proxy execution", "Defense Evasion", ("sysmon", "sentinelone")),
    ("T1110", "Brute force", "Credential Access", ("wazuh", "m365", "fortigate", "paloalto")),
    ("T1003", "OS credential dumping (LSASS)", "Credential Access", ("sysmon", "sentinelone")),
    ("T1558", "Kerberos ticket attacks", "Credential Access", ("wazuh", "active_directory")),
    ("T1555", "Credentials from password stores", "Credential Access", ("sentinelone", "sysmon")),
    ("T1087", "Account discovery", "Discovery", ("sysmon", "wazuh")),
    ("T1046", "Network service discovery (scans)", "Discovery", ("clear_ndr", "fortigate", "paloalto")),
    ("T1018", "Remote system discovery", "Discovery", ("clear_ndr", "sysmon")),
    ("T1021", "Remote services (RDP, SMB, WinRM)", "Lateral Movement", ("wazuh", "clear_ndr", "sysmon")),
    ("T1570", "Lateral tool transfer", "Lateral Movement", ("clear_ndr",)),
    ("T1550", "Use alternate authentication material", "Lateral Movement", ("wazuh", "active_directory")),
    ("T1114", "Email collection (forwarding rules)", "Collection", ("m365",)),
    ("T1560", "Archive collected data", "Collection", ("sysmon", "sentinelone")),
    ("T1071", "Application layer protocol (C2)", "Command and Control", ("clear_ndr", "fortigate", "paloalto")),
    ("T1572", "Protocol tunnelling (DNS, SSH)", "Command and Control", ("clear_ndr",)),
    ("T1090", "Proxy (TOR and others)", "Command and Control", ("clear_ndr", "fortigate", "paloalto")),
    ("T1105", "Ingress tool transfer", "Command and Control", ("clear_ndr", "fortigate", "paloalto", "sysmon")),
    ("T1568", "Dynamic resolution (DDNS, DGA)", "Command and Control", ("clear_ndr",)),
    ("T1041", "Exfiltration over C2 channel", "Exfiltration", ("clear_ndr", "fortigate", "paloalto")),
    ("T1048", "Exfiltration over alternative protocol", "Exfiltration", ("clear_ndr", "fortigate", "paloalto")),
    ("T1567", "Exfiltration to web service (cloud storage)", "Exfiltration", ("fortigate", "paloalto", "clear_ndr")),
    ("T1486", "Data encrypted for impact (ransomware)", "Impact", ("sentinelone",)),
    ("T1490", "Inhibit system recovery (shadow copies)", "Impact", ("sysmon", "sentinelone", "wazuh")),
    ("T1489", "Service stop", "Impact", ("wazuh", "sysmon")),
    ("T1531", "Account access removal", "Impact", ("m365", "wazuh", "active_directory")),
)


def connected(db: Session, now: datetime) -> set[str]:
    """Sources delivering data in the last day; Sysmon when its events reached Wazuh in the last week."""
    from .sysmon import GROUP
    out = {r.name for r in db.execute(select(ConnectorStatus).where(ConnectorStatus.name.in_(list(SOURCES)))).scalars()
           if r.last_success and now - r.last_success <= FRESH}
    if db.execute(select(Alert.id).where(Alert.ts >= now - timedelta(days=7),
                                         or_(Alert.rule_groups.any("sysmon"), Alert.rule_groups.any(GROUP)))
                  .limit(1)).first():
        out.add("sysmon")
    return out


def observed(db: Session, since: datetime) -> dict[str, dict]:
    """Per ATT&CK id tagged on stored alerts: count, last seen and the sources that raised them."""
    t = func.unnest(Alert.mitre_ids).label("t")
    sub = select(t, Alert.source, Alert.ts).where(Alert.ts >= since).subquery()
    rows = db.execute(select(sub.c.t, sub.c.source, func.count(), func.max(sub.c.ts))
                      .group_by(sub.c.t, sub.c.source)).all()
    out: dict[str, dict] = {}
    for tid, source, n, last in rows:
        o = out.setdefault(str(tid).upper(), {"alerts": 0, "last_seen": None, "seen_by": set()})
        o["alerts"] += n
        o["last_seen"] = max(filter(None, (o["last_seen"], last)), default=None)
        o["seen_by"].add(source)
    return out


def assess(db: Session, now: datetime | None = None) -> dict:
    from . import hunting
    now = now or datetime.now(UTC)
    have = connected(db, now)
    seen = observed(db, now - WINDOW)
    rows = []
    for tid, name, tactic, sources in TECHNIQUES:
        hits = [v for k, v in seen.items() if k == tid or k.startswith(tid + ".")]
        alerts = sum(h["alerts"] for h in hits)
        last = max((h["last_seen"] for h in hits if h["last_seen"]), default=None)
        by = sorted({s for h in hits for s in h["seen_by"]})
        live = [s for s in sources if s in have]
        state = "detected" if alerts else "covered" if live else "blind"
        hunts = [h.title for h in hunting.HUNTS if any(tid == m or tid.startswith(m + ".") or m.startswith(tid + ".") for m in h.mitre)]
        rows.append({"id": tid, "name": name, "tactic": tactic, "state": state, "alerts": alerts, "last_seen": last,
                     "seen_by": by, "sources": [SOURCES[s] for s in sources], "connected": [SOURCES[s] for s in live],
                     "missing": [SOURCES[s] for s in sources if s not in have], "hunts": hunts,
                     "url": "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"})
    counts = {s: sum(1 for r in rows if r["state"] == s) for s in ("detected", "covered", "blind")}
    seeing = counts["detected"] + counts["covered"]
    # The connector that would close the most blind spots
    gain = {s: sum(1 for r in rows if r["state"] == "blind" and SOURCES[s] in r["missing"]) for s in SOURCES if s not in have}
    best = max(gain, key=gain.get) if gain and max(gain.values()) else None
    return {"techniques": rows, "tactics": list(TACTICS), "counts": counts,
            "visibility": round(100 * seeing / len(rows)), "connected": sorted(SOURCES[s] for s in have),
            "best_next": {"source": SOURCES[best], "closes": gain[best]} if best else None,
            "window_days": WINDOW.days, "checked_at": now}
