# ruff: noqa: E501  (report text)
"""Security posture report: every finding and open incident the console holds, grouped into areas, with a score
per area, an overall rating, what happens if each issue is left alone, and the steps to fix it.

Scoring (shown in the report so it can be checked):
- Each open finding or incident counts by severity: critical 20, high 10, medium 4, low 1 points.
- Area score = 100 / (1 + points / 40): no issues 100; 40 points (two criticals, or four highs) 50.
- An area with no connected data source cannot be judged; it counts as 50 (unknown risk) and is listed as a gap.
- Overall = the weighted average of the areas (weights below). Grade: A 90+, B 75+, C 60+, D 40+, F below 40.
"""

from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

POINTS = {"critical": 20, "high": 10, "medium": 4, "low": 1}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
UNKNOWN = 50

# key, title, weight, finding/incident code prefixes, data sources (connector names; "feed:" = feed status)
AREAS = [
    ("identity", "Microsoft 365 and identity", 25, ("PS-", "ID-"), ("m365",)),
    ("endpoints", "Endpoints (computers and servers)", 20, ("EP-",), ("sentinelone", "wazuh")),
    ("ad", "Active Directory", 15, ("AD-",), ("active_directory",)),
    ("vulns", "Vulnerabilities and patching", 15, ("VU-",), ("feed:wazuh_vulns",)),
    ("network", "Network and firewall", 10, ("NET-",), ("fortigate", "clear_ndr", "paloalto")),
    ("exposure", "Dark web and exposure", 15, ("DW-",), ("integration:xposedornot", "integration:hibp", "integration:hudsonrock")),
]

IMPACT = {
    "identity": "Accounts are the front door to email, files and every cloud application. Without MFA and with legacy sign-in open, one guessed or stolen password is enough for a full account takeover, which typically leads to invoice fraud from your own mailbox, data theft and phishing of your customers and partners.",
    "endpoints": "Computers without endpoint protection, or with protection weakened, are where ransomware and password-stealing malware start. One infected computer can encrypt shared drives and spread to servers within hours, stopping operations until systems are rebuilt.",
    "ad": "Active Directory controls every Windows login. Weak settings let an attacker who gets one ordinary account become domain administrator, which means control of every server, every backup and every user.",
    "vulns": "Unpatched software with known exploits is the most common way in after stolen passwords. Attackers scan the internet for these within days of publication; ransomware groups use exactly these weaknesses.",
    "network": "Traffic to and from known-bad addresses, blocked attacks on the VPN and malicious websites show who is targeting you. Ignored, they become the first step of a breach that nobody noticed.",
    "exposure": "Your staff's passwords and logins found on the dark web or in stealer logs are already in criminals' hands. Until those passwords are changed and sessions revoked, anyone who buys them can sign in as your staff.",
}

CODE_IMPACT = {
    "DW-03": "Stolen logins are sold and reused: an attacker can sign in as this person, read and send email, and reach anything the account can reach.",
    "DW-04": "Access offered for sale means someone is actively trying to sell a way into your organisation.",
    "DW-06": "A staff login captured by malware is usable until the password is changed.",
    "DW-01": "A password in clear text in a public breach is tried automatically against your sign-in pages.",
    "EP-06": "A computer in use without endpoint protection is invisible to the SOC and unprotected against ransomware.",
    "EP-05": "A threat detected on an endpoint that is not resolved may still be active.",
    "EP-13": "Programs behaving like an attacker (stealing passwords, deleting backups, switching off protection) are the last warning before data theft or ransomware.",
    "EP-14": "Without Sysmon, the SOC cannot see which program did what on these computers, which slows every investigation.",
    "VU-01": "This weakness is being exploited in real attacks today; it is one of the first things attackers try.",
    "VU-02": "Critical vulnerabilities can give an attacker full control of the affected systems.",
    "PS-01": "Without MFA for everyone, a single phished password gives full access to the account.",
    "PS-02": "Legacy sign-in bypasses MFA completely and is the main target of password spraying.",
    "ID-01": "An account under password attack without MFA is one correct guess away from takeover.",
    "ID-02": "A suspicious successful sign-in may be an attacker already inside the account.",
}

SOC_POINTS = [
    "Attacks happen at night and on weekends: the average intrusion is found by monitoring within hours, but takes months when nobody is watching.",
    "Every finding in this report changes over time: new staff, new devices, new vulnerabilities every week. A one-time fix decays without continuous checks.",
    "Monitoring links events across sources (a stolen login, a failed sign-in spike, a new mailbox rule) that look harmless on their own.",
    "Early response is cheap: resetting one password today costs minutes; recovering from ransomware costs weeks of downtime, data loss and reputation.",
    "Insurers, auditors and regulators expect evidence of continuous monitoring and timely response; this console keeps that evidence.",
]


def grade(score: float) -> tuple[str, str]:
    for g, lo, label in (("A", 90, "Strong"), ("B", 75, "Good"), ("C", 60, "Fair"), ("D", 40, "Weak")):
        if score >= lo:
            return g, label
    return "F", "Critical"


def area_score(points: float) -> int:
    return round(100 / (1 + points / 40))


def _monitored(db: Session, sources: tuple[str, ...], now: datetime) -> list[str]:
    from . import integrations as ig
    from .models import FeedStatus
    from .routers.system import connector_state
    on = []
    added = {r.template for r in ig.added(db) if r.enabled}
    for s in sources:
        if s.startswith("feed:"):
            st = FeedStatus.find(db, s[5:])
            if st and st.last_success and now - st.last_success < timedelta(days=2):
                on.append(s[5:])
        elif s.startswith("integration:"):
            if s[12:] in added:
                on.append(s[12:])
        elif connector_state(db, s, now)[0] in ("connected", "degraded"):
            on.append(s)
    return on


def build(db: Session, now: datetime | None = None) -> dict:
    from . import incidents
    from .models import Alert, Endpoint, Incident
    from .routers.alerts import _findings
    now = now or datetime.now(UTC)
    findings = _findings(db)
    open_inc = db.execute(select(Incident).where(Incident.status.in_(incidents.OPEN),
                                                 Incident.handled_auto.is_(False))).scalars().all()
    items = [{"kind": "finding", "code": f.get("code") or "", "severity": f["severity"], "title": f["title"],
              "subject": f.get("subject"), "steps": f.get("steps"), "seen": f.get("seen")} for f in findings]
    items += [{"kind": "incident", "code": i.code or "", "severity": i.severity, "title": i.title, "subject": i.subject,
               "steps": None, "seen": i.last_seen, "id": i.id, "status": i.status} for i in open_inc]

    def area_of(code: str) -> str:
        for key, _, _, prefixes, _ in AREAS:
            if any(code.startswith(p) for p in prefixes):
                return key
        return "endpoints"

    areas = []
    for key, title, weight, _, sources in AREAS:
        mine = [dict(x, impact=CODE_IMPACT.get(x["code"]) or CODE_IMPACT.get(x["code"][:5]) or IMPACT[key])
                for x in items if area_of(x["code"]) == key]
        mine.sort(key=lambda x: (-RANK.get(x["severity"], 0), x["kind"] != "incident"))
        on = _monitored(db, sources, now)
        pts = sum(POINTS.get(x["severity"], 0) for x in mine)
        score = area_score(pts) if on else None
        counts = Counter(x["severity"] for x in mine)
        areas.append({"key": key, "title": title, "weight": weight, "monitored": bool(on), "sources": on,
                      "score": score, "grade": grade(score)[0] if score is not None else None,
                      "counts": {s: counts.get(s, 0) for s in ("critical", "high", "medium", "low")},
                      "incidents": sum(1 for x in mine if x["kind"] == "incident"), "impact": IMPACT[key],
                      "items": mine[:60], "more": max(0, len(mine) - 60)})
    total_w = sum(a["weight"] for a in areas)
    overall = round(sum((a["score"] if a["score"] is not None else UNKNOWN) * a["weight"] for a in areas) / total_w)
    g, label = grade(overall)
    weight_of = {a["key"]: a["weight"] for a in areas}
    ranked = sorted(({**x, "area": a["key"], "area_title": a["title"]} for a in areas for x in a["items"]),
                    key=lambda x: (-RANK.get(x["severity"], 0), -weight_of[x["area"]], x["kind"] != "incident"))

    since = now - timedelta(days=30)
    alerts_30d = db.execute(select(func.count()).select_from(Alert).where(Alert.ts >= since)).scalar_one()
    opened = db.execute(select(func.count()).select_from(Incident).where(Incident.created_at >= since)).scalar_one()
    closed_rows = db.execute(select(Incident.created_at, Incident.updated_at).where(
        Incident.status.in_(incidents.CLOSED), Incident.updated_at >= since)).all()
    hours = [(u - c).total_seconds() / 3600 for c, u in closed_rows if u and c and u >= c]
    agents = dict(db.execute(select(Endpoint.source, func.count()).group_by(Endpoint.source)).all())
    return {
        "generated_at": now, "overall": {"score": overall, "grade": g, "label": label},
        "areas": [{k: v for k, v in a.items() if k != "items"} | {"items": a["items"]} for a in areas],
        "priorities": ranked[:20],
        "totals": {s: sum(a["counts"][s] for a in areas) for s in ("critical", "high", "medium", "low")},
        "open_incidents": len(open_inc),
        "monitoring": {"alerts_30d": alerts_30d, "incidents_opened_30d": opened, "incidents_closed_30d": len(closed_rows),
                       "mean_hours_to_close": round(sum(hours) / len(hours), 1) if hours else None,
                       "agents": agents, "areas_monitored": sum(1 for a in areas if a["monitored"]), "areas": len(areas)},
        "method": {"points": POINTS, "unknown": UNKNOWN,
                   "text": "Each open finding or incident counts by severity (critical 20, high 10, medium 4, low 1 points). "
                           "Area score = 100 / (1 + points / 40). An area without a connected data source counts as 50 "
                           "(unknown risk). Overall = weighted average of the areas. Grade A 90+, B 75+, C 60+, D 40+, F below 40."},
        "soc": SOC_POINTS,
    }
