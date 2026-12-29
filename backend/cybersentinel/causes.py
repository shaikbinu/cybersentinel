"""Root causes: one weakness of a customer that explains several open incidents.

A queue of thirty incidents that all say "this account signed in from abroad with a password alone" hides the one
thing to act on: the tenant does not ask for MFA. verdict.refresh() names the cause of an incident when the evidence
supports exactly that reading and nothing stronger; the Incidents page then shows one issue with the incidents under
it. Nothing is closed, handled or hidden by this: every incident stays open and is judged again on every pass, and it
leaves its group the moment it shows more than the cause explains (a sign-in after failed attempts, an address on a
threat list, the Fast path lane, an administrator, three or more countries).

A cause groups only from MIN_GROUP incidents up: one or two incidents are quicker to read on their own.
"""

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .models import Alert, ConnectorStatus, Incident

MIN_GROUP = 3
SOFT_BASIS = {"basis_newcountry", "basis_travel"}     # a sign-in flagged for its place alone

CAUSES: dict[str, dict] = {
    "m365_mfa_not_enforced": {
        "title": "Microsoft 365 does not ask for MFA: accounts sign in from unusual places with a password alone",
        "severity": "high",
        "what": "Security defaults are off and no Conditional Access policy requires MFA for all users. Each incident "
                "below is a successful sign-in from a new country or an impossible journey whose record says no MFA "
                "was asked for. With a password alone the records cannot tell the user from an attacker, so every "
                "one of them stays open until MFA is enforced or a person confirms it.",
        "fix": ["Check that the emergency (break-glass) account works and is excluded, so nobody is locked out.",
                "Require MFA for all users: a Conditional Access policy (report-only first, then a pilot group, then "
                "everyone), or security defaults where there is no Entra ID P1.",
                "Block legacy authentication, which skips MFA.",
                "Then confirm the sign-ins below with their users; reset the password of any that was not the user."],
    },
    "m365_password_guessing": {
        "title": "Password guessing against Microsoft 365 accounts (no successful sign-in seen)",
        "severity": "medium",
        "what": "Several accounts receive failed sign-ins from many outside addresses or countries. No suspicious "
                "successful sign-in is recorded for the accounts below. An account leaves this group and is shown on "
                "its own as soon as a sign-in succeeds.",
        "fix": ["Require MFA for all users and block legacy authentication (the usual target of password spraying).",
                "Make sure the accounts below have MFA registered and no weak or reused password.",
                "Consider blocking sign-ins from countries where the organisation has nobody."],
    },
}


def mfa_unenforced(db: Session) -> bool:
    """True when the customer's Microsoft 365 posture was read and nothing enforces MFA for all users. False when it
    is enforced or when the posture is unknown: an unknown posture explains nothing."""
    st = ConnectorStatus.find(db, "m365")
    posture = ((st.detail or {}) if st else {}).get("posture") or {}
    ca = posture.get("conditional_access")
    if posture.get("security_defaults") is not False or not isinstance(ca, dict):
        return False
    return not ca.get("mfa_all_users")


def of(inc: Incident, alerts: list[Alert], verdict: str, unenforced: bool, on_threat_list) -> str | None:
    """The cause that fully explains this incident, or None. `on_threat_list(ip)` is the threat-list lookup."""
    if inc.rule != "m365_account" or verdict != "check" or inc.lane == "fast" or inc.assignee:
        return None
    t = (inc.title or "").lower()
    if "emergency account" in t or "administrator" in t:
        return None
    if any((f or {}).get("key") == "reputation_bad" for f in (inc.score_factors or [])):
        return None
    oks = [a for a in alerts if "authentication_success" in (a.rule_groups or []) and a.level >= 10]
    if not oks:
        return "m365_password_guessing" if "under attack" in t else None
    if not unenforced or "under attack" in t:
        return None
    countries = set()
    for a in oks:
        raw = a.raw or {}
        facts = raw.get("facts") or {}
        basis = {g for g in (a.rule_groups or []) if g.startswith("basis_")}
        if not basis or basis - SOFT_BASIS or on_threat_list(a.src_ip):
            return None
        if facts.get("mfa_satisfied") is not False or facts.get("mfa_source") != "sign-in log":
            return None                                  # MFA unknown: not explained by "MFA is not asked for"
        countries.add(str(raw.get("country") or ""))
    return "m365_mfa_not_enforced" if len(countries) <= 2 else None


def ungroup_small(db: Session, open_statuses: tuple) -> None:
    """A cause shared by fewer than MIN_GROUP open incidents is not an issue: those incidents list on their own."""
    rows = db.execute(select(Incident.cause, func.count()).where(
        Incident.status.in_(open_statuses), Incident.handled_auto.is_(False), Incident.cause.is_not(None))
        .group_by(Incident.cause)).all()
    small = [c for c, n in rows if n < MIN_GROUP or c not in CAUSES]
    if small:
        for inc in db.execute(select(Incident).where(Incident.cause.in_(small))).scalars():
            inc.cause = None


def issues(db: Session, open_statuses: tuple) -> list[dict]:
    """One entry per cause with its open incidents: how many, the highest risk and lane among them, the newest."""
    out = []
    rows = db.execute(select(Incident).where(
        Incident.status.in_(open_statuses), Incident.handled_auto.is_(False), Incident.cause.is_not(None))
        .order_by(Incident.last_seen.desc())).scalars().all()
    by: dict[str, list[Incident]] = {}
    for i in rows:
        by.setdefault(i.cause, []).append(i)
    lane_rank = {"fast": 3, "alert": 2, "queue": 1, "drop": 0}
    for key, incs in by.items():
        c = CAUSES.get(key)
        if not c:
            continue
        risks = [max(v for v in (i.verdict_score, i.ai_score, 0) if v is not None) for i in incs]
        lanes = [i.lane for i in incs if i.lane]
        out.append({"key": key, "title": c["title"], "severity": c["severity"], "what": c["what"], "fix": c["fix"],
                    "incidents": len(incs), "risk": max(risks, default=0),
                    "lane": max(lanes, key=lambda x: lane_rank.get(x, 0)) if lanes else None,
                    "subjects": sorted({i.subject for i in incs if i.subject})[:200],
                    "first_seen": min(i.first_seen for i in incs), "last_seen": max(i.last_seen for i in incs)})
    return sorted(out, key=lambda x: (-{"critical": 4, "high": 3, "medium": 2, "low": 1}.get(x["severity"], 0),
                                      -x["incidents"]))
