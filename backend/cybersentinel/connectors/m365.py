"""Microsoft 365 / Entra ID connector (container cs-m365, module 8). Read-only: Microsoft Graph with an app
registration (client credentials) that has read-only application permissions:

- SecurityAlert.Read.All         Defender XDR / Microsoft 365 security alerts (alerts_v2)
- IdentityRiskEvent.Read.All     Entra ID Protection risk detections (needs Entra ID P2; skipped if not licensed)
- AuditLog.Read.All              sign-in logs (needs Entra ID P1) and MFA registration details
- Policy.Read.All                security defaults and Conditional Access policies (posture)
- Directory.Read.All             directory roles and their members (posture)

Every two minutes: new security alerts, risk detections and failed sign-ins (invalid password, unknown user, locked
out, disabled account) are stored as alerts. Successful sign-ins are judged per account (judge_successes) and only
kept when they are suspicious: after 5+ failures of that same account within an hour from an address new for it, from
an address that failed for 5+ different accounts (spraying), with an Entra ID risk detection, or from a country new
for that account. A success from one of the organisation's own addresses (learned: 5+ accounts signed in from it in
30 days, or on the allow-list on the card) is never an alert. At most one alert per account, address and day.
Every six hours: an identity posture snapshot (MFA registration, security defaults,
Conditional Access, Global Administrators) for the M365 Security page. User names are kept in the alert data,
never in titles. Nothing is ever changed in the tenant.

The tenant is on the internet: requests go through the egress proxy, to login.microsoftonline.com and
graph.microsoft.com only, after an administrator approved them on the Integrations page (Internet access).

Run:  python -m cybersentinel.connectors.m365            (loop)
      python -m cybersentinel.connectors.m365 --health   (exit 0 if the loop is alive)
"""

import ipaddress
import json
import logging
import re
import sys
import time
import urllib.parse
from collections import Counter, defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..db import scope_of
from ..feeds import clean
from ..models import Alert, ConnectorStatus, M365SigninSeen
from ..providers import ServiceError, http
from . import lan

log = logging.getLogger("cybersentinel.connectors.m365")
NAME = "m365"
LOGIN = "https://login.microsoftonline.com"
GRAPH = "https://graph.microsoft.com/v1.0"
# The v1.0 sign-in record has no MFA field. The beta record has authenticationRequirement and authenticationDetails,
# so successful sign-ins are read from beta (same host, same permission) and from v1.0 when beta refuses.
GRAPH_BETA = "https://graph.microsoft.com/beta"
BASE_HOSTS = ("login.microsoftonline.com", "graph.microsoft.com")
BACKFILL = timedelta(hours=24)
MAX_PAGES = 10
POSTURE_EVERY = 6 * 3600
DEVICE = "Microsoft 365"
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
GRAPH_SCOPE = "https://graph.microsoft.com/.default"
_token: dict[str, Any] = {"value": None, "until": 0.0, "key": None}    # Graph
_tokens: dict[str, dict[str, Any]] = {}                                 # other scopes (Office 365 Management API)
_last_posture: dict = {}      # per customer (scope): one customer's pass never uses up another's turn
_last_activity: dict = {}
ACTIVITY_EVERY = 5 * 60

# Failed sign-ins worth keeping (Entra sign-in error codes); the rest (MFA prompts, "keep me signed in", expired
# sessions, Conditional Access interrupts) are routine.
FAIL_CODES = {
    50126: ("invalid user name or password", 5),
    50034: ("user account does not exist", 5),
    50053: ("account locked (smart lockout) or sign-in from a malicious address", 7),
    50057: ("account disabled", 5),
    50055: ("password expired", 3),
    53003: ("blocked by Conditional Access", 5),
    # The password was right and the second factor failed or was denied: somebody else may hold the password
    500121: ("the password was accepted, MFA failed or was denied", 6),
}
MFA_FAILED = 500121
MFA_FAILS_FOR_ATTEMPT = 5      # of one account from outside addresses in 24 hours
# Short reason and MFA result for the Failed sign-ins table (the password step comes before MFA)
REASONS = {50126: "wrong password", 50034: "unknown account", 50053: "locked out", 50057: "account disabled",
           50055: "password expired", 53003: "blocked by Conditional Access", 500121: "MFA failed or denied"}
PASSWORD_STAGE = {50126, 50034, 50053, 50057, 50055}

# Judging successful sign-ins (per account, see judge_successes)
WINDOW = timedelta(hours=1)
FAILS_FOR_ACCOUNT = 5          # failures of the same account within WINDOW
SPRAY_ACCOUNTS = 5             # different accounts failing from one address within WINDOW
ORG_MIN_ACCOUNTS = 5           # accounts that signed in from one address: the organisation's own (shared NAT)
ORG_DAYS = 30
ORG_AGE = timedelta(days=3)    # an address is the organisation's own only after it has been in use this long
LEARNING = timedelta(days=7)
ATTACK_WINDOW = timedelta(hours=24)  # slow, distributed attempts on one account
TRAVEL = timedelta(hours=2)          # two countries for one account within this time: impossible travel
NEVER_USE_DEFAULT = "emergency, breakglass, break-glass, break.glass"   # "new country" needs a week of history first
KEEP_SEEN = timedelta(days=90)
SUCCESS_SELECT = ("id,createdDateTime,userPrincipalName,ipAddress,location,status,appDisplayName,clientAppUsed,"
                  "riskLevelDuringSignIn,riskEventTypes_v2,riskState,conditionalAccessStatus")
SUCCESS_SELECT_BETA = SUCCESS_SELECT + ",authenticationRequirement,authenticationDetails"
MFA_BACKFILL = 60                    # stored sign-ins re-read for their MFA result, per poll
SYNC_ROLE = "d29b2b05-8046-44ba-8758-1e26182fcf32"      # Directory Synchronization Accounts (Entra Connect)
SEV_LEVEL = {"high": 12, "medium": 10, "low": 7, "informational": 4}


def _ts(v: Any) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _sev(level: int) -> str:
    return "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 5 else "low"


def _settings(db: Session) -> dict:
    from .. import integrations
    return integrations.settings(db, NAME)


# -- Normalisation (pure functions) ------------------------------------------------------------------------------------

def normalise_alert(a: dict) -> dict | None:
    """One Graph security alert (alerts_v2) as an alert row."""
    ts = _ts(a.get("createdDateTime"))
    if ts is None or not a.get("id"):
        return None
    level = SEV_LEVEL.get(str(a.get("severity") or "").lower(), 7)
    status = str(a.get("status") or "").lower()
    if status == "resolved" or str(a.get("classification") or "").lower() in ("falsepositive", "benignpositive"):
        level = max(3, level - 4)
    users, devices, ips = [], [], []
    for ev in a.get("evidence") or []:
        if not isinstance(ev, dict):
            continue
        acct = ev.get("userAccount") if isinstance(ev.get("userAccount"), dict) else {}
        if acct.get("userPrincipalName"):
            users.append(clean(acct["userPrincipalName"], 128))
        if ev.get("deviceDnsName"):
            devices.append(clean(ev["deviceDnsName"], 128))
        if ev.get("ipAddress"):
            ips.append(clean(ev["ipAddress"], 64))
    source = clean(a.get("serviceSource"), 64) or "microsoft365"
    techniques = [clean(t, 16) for t in a.get("mitreTechniques") or [] if str(t)[:1] == "T"]
    return {
        "source": NAME, "external_id": clean(f"alert:{a['id']}", 200), "ts": ts, "level": level,
        "severity": _sev(level), "rule_id": clean(f"m365-{(a.get('category') or 'alert').lower()}", 32),
        "rule_description": clean(f"Microsoft 365: {a.get('title') or 'security alert'} ({source})", 300),
        "rule_groups": ["m365", "security_alert", source.lower()],
        "mitre_ids": list(dict.fromkeys(techniques))[:20], "mitre_tactics": [],
        "agent_id": None, "agent_name": devices[0] if devices else DEVICE, "agent_ip": None,
        "src_ip": ips[0] if ips else None, "location": clean(a.get("alertWebUrl"), 300) or None,
        "raw": {"title": a.get("title"), "severity": a.get("severity"), "status": status,
                "category": a.get("category"), "serviceSource": source, "detectionSource": a.get("detectionSource"),
                "classification": a.get("classification"), "users": users[:10], "devices": devices[:10],
                "ips": ips[:10], "url": a.get("alertWebUrl"), "description": clean(a.get("description"), 1000)},
    }


def normalise_risk(r: dict) -> dict | None:
    """One Entra ID Protection risk detection as an alert row."""
    ts = _ts(r.get("detectedDateTime"))
    if ts is None or not r.get("id"):
        return None
    level = {"high": 12, "medium": 10, "low": 6}.get(str(r.get("riskLevel") or "").lower(), 6)
    state = str(r.get("riskState") or "").lower()
    if state in ("dismissed", "remediated", "confirmedsafe"):
        level = max(3, level - 4)
    loc = r.get("location") if isinstance(r.get("location"), dict) else {}
    event = clean(r.get("riskEventType"), 64) or "risk"
    return {
        "source": NAME, "external_id": clean(f"risk:{r['id']}", 200), "ts": ts, "level": level,
        "severity": _sev(level), "rule_id": clean(f"m365-risk-{event}", 32),
        "rule_description": clean(f"Entra ID Protection: {event} ({r.get('riskLevel') or 'unknown'} risk, {state})",
                                  300),
        "rule_groups": ["m365", "identity_risk"], "mitre_ids": [], "mitre_tactics": [],
        "agent_id": None, "agent_name": DEVICE, "agent_ip": None, "src_ip": clean(r.get("ipAddress"), 64) or None,
        "location": None,
        "raw": {"user": r.get("userPrincipalName"), "riskEventType": event, "riskLevel": r.get("riskLevel"),
                "riskState": state, "detail": r.get("riskDetail"), "country": loc.get("countryOrRegion"),
                "city": loc.get("city"), "activity": r.get("activity"), "source": r.get("source")},
    }


def is_sync_account(upn: str | None) -> bool:
    """Entra Connect's directory sync account (Sync_<server>_<id>@<tenant>.onmicrosoft.com): it cannot use MFA."""
    u = str(upn or "").lower()
    return u.startswith("sync_") and u.endswith(".onmicrosoft.com")


def mfa_result(code: int, st: dict) -> str:
    detail = clean(st.get("additionalDetails"), 160)
    if detail and "mfa" in detail.lower():
        return detail
    if code in PASSWORD_STAGE:
        return "not reached (the password step failed)"
    return detail or "not recorded"


def normalise_signin(s: dict) -> dict | None:
    """A failed sign-in with one of FAIL_CODES (successes are judged per account by judge_successes)."""
    ts = _ts(s.get("createdDateTime"))
    st = s.get("status") if isinstance(s.get("status"), dict) else {}
    try:
        code = int(st.get("errorCode") or 0)
    except (TypeError, ValueError):
        return None
    if ts is None or not s.get("id") or code not in FAIL_CODES:
        return None
    loc = s.get("location") if isinstance(s.get("location"), dict) else {}
    what, level = FAIL_CODES[code]
    if malicious_block(code, st.get("failureReason")):
        what = "blocked by Entra ID, address with malicious activity"
    raw = {"user": s.get("userPrincipalName"), "app": s.get("appDisplayName"), "client": s.get("clientAppUsed"),
           "errorCode": code,
           "reason": "blocked: malicious address" if malicious_block(code, st.get("failureReason")) else REASONS[code],
           "failureReason": clean(st.get("failureReason"), 200),
           "mfa": mfa_result(code, st), "country": loc.get("countryOrRegion"), "city": loc.get("city"),
           "userAgent": clean(s.get("userAgent"), 300), "conditionalAccess": s.get("conditionalAccessStatus")}
    return {"source": NAME, "external_id": clean(f"signin:{s['id']}", 200), "ts": ts, "level": level,
            "severity": _sev(level), "rule_id": f"m365-signin-{code}",
            "rule_description": f"Microsoft 365 sign-in failed: {what}",
            "rule_groups": ["m365", "signin", "authentication_failed"],
            "mitre_ids": ["T1110"] if code in (50126, 50053) else [], "mitre_tactics": [],
            "agent_id": None, "agent_name": DEVICE, "agent_ip": None,
            "src_ip": clean(s.get("ipAddress"), 64) or None, "location": clean(s.get("appDisplayName"), 300) or None,
            "raw": raw}


# Directory audit log (AuditLog.Read.All): changes worth a look. activity name -> (rule, level, title)
PRIVILEGED = ("global administrator", "privileged role administrator", "privileged authentication administrator",
              "security administrator", "exchange administrator", "sharepoint administrator", "user administrator",
              "application administrator", "cloud application administrator", "hybrid identity administrator",
              "authentication administrator", "conditional access administrator", "intune administrator")
AUDIT_RULES = {
    "consent to application": ("m365-dir-consent", 10, "Consent given to an application"),
    "add app role assignment to service principal": ("m365-dir-appperm", 10,
                                                     "Application permission granted to an app"),
    "add delegated permission grant": ("m365-dir-oauthgrant", 8, "Delegated (OAuth) permission granted to an app"),
    "add application": ("m365-dir-newapp", 7, "Application registered"),
    "add service principal credentials": ("m365-dir-spcred", 10, "Credential added to an app's service principal"),
    "update application – certificates and secrets management ": ("m365-dir-appsecret", 10,
                                                                  "Secret or certificate added to an application"),
    "add conditional access policy": ("m365-dir-ca-add", 10, "Conditional Access policy added"),
    "update conditional access policy": ("m365-dir-ca-update", 10, "Conditional Access policy changed"),
    "delete conditional access policy": ("m365-dir-ca-delete", 12, "Conditional Access policy deleted"),
    "disable strong authentication": ("m365-dir-mfa-off", 10, "Per-user MFA turned off for a user"),
    "user deleted security info": ("m365-dir-mfa-del", 8, "A user removed an MFA method"),
    "admin deleted security info": ("m365-dir-mfa-admdel", 8, "An administrator removed a user's MFA method"),
    "admin registered security info": ("m365-dir-mfa-admreg", 8, "An administrator registered an MFA method for a "
                                                                 "user"),
    "user registered security info": ("m365-dir-mfa-reg", 4, "A user registered an MFA method"),
    "reset user password": ("m365-dir-pwreset", 7, "An administrator reset a user's password"),
    "reset password (by admin)": ("m365-dir-pwreset", 7, "An administrator reset a user's password"),
    "invite external user": ("m365-dir-guest", 8, "Guest user invited"),
    "add user": ("m365-dir-useradd", 5, "User created"),
    "delete user": ("m365-dir-userdel", 5, "User deleted"),
    "register device": ("m365-dir-device", 4, "Device registered"),
    "add device": ("m365-dir-device", 4, "Device added"),
    "set domain authentication": ("m365-dir-federation", 12, "Domain authentication (federation) changed"),
    "set federation settings on domain": ("m365-dir-federation", 12, "Domain federation settings changed"),
    "add partner to company": ("m365-dir-partner", 10, "Partner (delegated admin) added to the tenant"),
}


def normalise_audit(e: dict) -> dict | None:
    """A directory audit event that matters for security (AUDIT_RULES, role assignments); routine ones: None.
    Who did it and to whom are in the data, never in the title."""
    ts = _ts(e.get("activityDateTime"))
    act = str(e.get("activityDisplayName") or "")
    if ts is None or not e.get("id"):
        return None
    targets = [t for t in e.get("targetResources") or [] if isinstance(t, dict)]
    role = None
    for t in targets:
        for m in t.get("modifiedProperties") or []:
            if isinstance(m, dict) and m.get("displayName") == "Role.DisplayName":
                role = clean(str(m.get("newValue") or "").strip('"[]'), 80)
    low = act.lower()
    if low.startswith(("add member to role", "add eligible member to role")):
        r = (role or "").lower()
        level = 12 if r in PRIVILEGED[:3] else 10 if r in PRIVILEGED else 6
        rule, title = "m365-dir-role", f"Directory role assigned: {role or 'unknown role'}"
        if "eligible" in low:
            title += " (eligible, PIM)"
    elif low in AUDIT_RULES:
        rule, level, title = AUDIT_RULES[low]
    else:
        return None
    if str(e.get("result") or "").lower() not in ("success", ""):
        level = min(level, 4)
        title += f" ({e.get('result')})"
    ini = e.get("initiatedBy") if isinstance(e.get("initiatedBy"), dict) else {}
    by_user = ini.get("user") if isinstance(ini.get("user"), dict) else {}
    by_app = ini.get("app") if isinstance(ini.get("app"), dict) else {}
    return {"source": NAME, "external_id": clean(f"audit:{e['id']}", 200), "ts": ts, "level": level,
            "severity": _sev(level), "rule_id": rule[:32], "rule_description": clean(f"Entra ID: {title}", 300),
            "rule_groups": ["m365", "directory_audit", clean(e.get("category"), 32).lower() or "other"],
            "mitre_ids": ["T1098"] if rule in ("m365-dir-role", "m365-dir-spcred", "m365-dir-appsecret",
                                                "m365-dir-appperm") else [],
            "mitre_tactics": [], "agent_id": None, "agent_name": DEVICE, "agent_ip": None,
            "src_ip": _valid_ip(by_user.get("ipAddress")), "location": clean(act, 300),
            "raw": {"activity": act, "category": e.get("category"), "result": e.get("result"),
                    "reason": clean(e.get("resultReason"), 200), "role": role,
                    "by": clean(by_user.get("userPrincipalName") or by_app.get("displayName"), 128) or None,
                    "user": clean(next((t.get("userPrincipalName") for t in targets if t.get("userPrincipalName")),
                                       None), 128) or None,
                    "targets": [clean(t.get("userPrincipalName") or t.get("displayName"), 128) for t in targets
                                if t.get("userPrincipalName") or t.get("displayName")][:5]}}


def posture_changes(old: dict, new: dict) -> list[dict]:
    """Alerts when MFA enforcement got weaker between two posture snapshots (security defaults, CA policies)."""
    out = []
    o_ca, n_ca = old.get("conditional_access") or {}, new.get("conditional_access") or {}
    pairs = [("security_defaults", old.get("security_defaults"), new.get("security_defaults"),
              "Security defaults were turned off"),
             ("mfa_all_users", o_ca.get("mfa_all_users"), n_ca.get("mfa_all_users"),
              "The Conditional Access policy requiring MFA for all users was turned off or removed"),
             ("blocks_legacy_auth", o_ca.get("blocks_legacy_auth"), n_ca.get("blocks_legacy_auth"),
              "The Conditional Access policy blocking legacy authentication was turned off or removed")]
    for key, was, now_, title in pairs:
        if was is True and now_ is False:
            ts = _ts(new.get("at")) or datetime.now(UTC)
            out.append({"source": NAME, "external_id": f"posture:{key}:{_iso(ts)}", "ts": ts, "level": 12,
                        "severity": _sev(12), "rule_id": "m365-posture-weaker",
                        "rule_description": f"Entra ID: {title}", "rule_groups": ["m365", "posture"],
                        "mitre_ids": ["T1556"], "mitre_tactics": [], "agent_id": None, "agent_name": DEVICE,
                        "agent_ip": None, "src_ip": None, "location": None, "raw": {"check": key}})
    return out


# -- Organisation addresses and the per-account baseline ---------------------------------------------------------------

def parse_networks(value: str | None) -> list:
    """The allow-list on the card: addresses or networks, comma-separated. Raises ValueError on a bad entry."""
    out = []
    for part in str(value or "").replace(";", ",").split(","):
        part = part.strip()
        if part:
            out.append(ipaddress.ip_network(part, strict=False))
    return out


class OrgAddresses:
    """The organisation's own internet addresses: learned (ORG_MIN_ACCOUNTS+ accounts signed in successfully from
    the address within ORG_DAYS) or on the allow-list. A success from one of them is normal (shared NAT)."""

    def __init__(self, learned: dict[str, int], nets: list):
        self.learned, self.nets = learned, nets

    def why(self, ip: str | None) -> str | None:
        if not ip:
            return None
        if ip in self.learned:
            return f"{self.learned[ip]} accounts signed in from it in {ORG_DAYS} days"
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        return "on the allow-list" if any(addr in n for n in self.nets) else None

    def __contains__(self, ip: object) -> bool:
        return self.why(ip if isinstance(ip, str) else None) is not None


def org_addresses(db: Session, s: dict | None = None, batch: dict[str, set] | None = None) -> OrgAddresses:
    now = datetime.now(UTC)
    since = now - timedelta(days=ORG_DAYS)
    start = db.execute(select(func.min(M365SigninSeen.first_seen))).scalar_one_or_none()
    learning = start is None or now - start < LEARNING
    accounts: dict[str, set] = defaultdict(set)
    oldest: dict[str, datetime] = {}
    for ip, acct, first in db.execute(select(M365SigninSeen.ip, M365SigninSeen.account, M365SigninSeen.first_seen)
                                      .where(M365SigninSeen.last_seen >= since)):
        accounts[ip].add(acct)
        oldest[ip] = min(oldest.get(ip, first), first)
    for ip, accts in (batch or {}).items():
        accounts[ip] |= accts
    if not learning:
        # After the first week an address is the organisation's own only once it has been in use for some days:
        # one address that signs in to five accounts today is what an attacker with five passwords looks like.
        accounts = {ip: a for ip, a in accounts.items() if ip in oldest and now - oldest[ip] >= ORG_AGE}
    try:
        nets = parse_networks((s if s is not None else _settings(db)).get("org_addresses"))
    except ValueError:
        nets = []
    return OrgAddresses({ip: len(a) for ip, a in accounts.items() if len(a) >= ORG_MIN_ACCOUNTS}, nets)


def _valid_ip(v: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(v or "").strip()))
    except ValueError:
        return None


def malicious_block(code: Any, reason: Any) -> bool:
    """Error 50053 is both smart lockout and Entra blocking an address with malicious activity."""
    return code == 50053 and "malicious" in str(reason or "").lower()


def account_pattern(fails: list[dict]) -> list[str]:
    """Why a set of failed sign-ins of ONE account (24 hours) looks like an attempt on it, or [] if it does not.
    Each item: src_ip, country, code, reason, org (True when from an organisation address). Failures from the
    organisation's own addresses (users mistyping) do not count."""
    ext = [f for f in fails if not f.get("org")]
    addrs = {f["src_ip"] for f in ext if f.get("src_ip")}
    countries = {f["country"] for f in ext if f.get("country")}
    why = []
    if len(addrs) >= 3:
        why.append(f"failures from {len(addrs)} different outside addresses")
    if len(countries) >= 2:
        why.append(f"failures from {len(countries)} countries ({', '.join(sorted(countries)[:6])})")
    blocked = sum(malicious_block(f.get("code"), f.get("reason")) for f in ext)
    locked = sum(f.get("code") == 50053 for f in ext) - blocked
    if locked:
        why.append(f"{locked} smart lockout(s)")
    if blocked:
        why.append(f"{blocked} sign-in(s) blocked by Entra as coming from a malicious address")
    mfa = sum(f.get("code") == MFA_FAILED for f in ext)
    if mfa >= MFA_FAILS_FOR_ATTEMPT:
        why.append(f"{mfa} sign-ins with the right password where MFA failed or was denied")
    return why


def never_use_patterns(s: dict) -> list[str]:
    v = s.get("never_use_accounts")
    return [p.strip().lower() for p in str(NEVER_USE_DEFAULT if v is None else v).split(",") if p.strip()]


def is_never_use(upn: Any, patterns: list[str]) -> bool:
    """An emergency (break-glass) account: kept for when everything else fails, so it never signs in normally."""
    local = str(upn or "").lower().split("@")[0]
    return bool(local) and any(p in local if "@" not in p else p == str(upn).lower() for p in patterns)


def mfa_state(x: dict) -> tuple[bool | None, str]:
    """(MFA satisfied, where that comes from) for a successful sign-in. None when the record does not say: the v1.0
    record has no MFA field, so silence there is not "no MFA"."""
    st = x.get("status") if isinstance(x.get("status"), dict) else {}
    steps = [d for d in x.get("authenticationDetails") or [] if isinstance(d, dict)]
    req = str(x.get("authenticationRequirement") or "").lower()
    if req or steps:
        second = any(d.get("succeeded") and ("multi" in str(d.get("authenticationStepRequirement") or "").lower()
                                             or "mfa" in str(d.get("authenticationStepResultDetail") or "").lower())
                     for d in steps)
        if second or req.startswith("multifactor"):
            return True, "sign-in log"
        if req.startswith("singlefactor"):
            return False, "sign-in log"
    if "mfa" in str(st.get("additionalDetails") or "").lower():
        return True, "status text"
    return None, "not recorded"


def mfa_text(state: bool | None, st: dict) -> str:
    if state is True:
        return clean(st.get("additionalDetails"), 160) or "satisfied"
    return "not asked for (single-factor sign-in)" if state is False else "not recorded"


def backfill_mfa(db: Session, token: str, now: datetime | None = None) -> int:
    """Stored successful sign-ins judged before the MFA result was read: fetch each one again and record it, so
    open incidents are judged on the fact instead of on its absence. Read-only at Microsoft; a few per poll."""
    now = now or datetime.now(UTC)
    rows = db.execute(select(Alert).where(
        Alert.source == NAME, Alert.rule_groups.any("authentication_success"), Alert.ts >= now - timedelta(days=21),
        Alert.raw["signin_id"].astext.is_not(None), Alert.raw["facts"]["mfa_reread"].astext.is_(None))
        .order_by(Alert.ts.desc()).limit(MFA_BACKFILL)).scalars().all()
    done = 0
    for a in rows:
        sid = str((a.raw or {}).get("signin_id") or "")
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", sid):
            state, src, st = None, "not recorded", {}
        else:
            try:
                x = _get(token, f"{GRAPH_BETA}/auditLogs/signIns/{sid}")
                state, src = mfa_state(x)
                st = x.get("status") if isinstance(x.get("status"), dict) else {}
            except NotPermitted:
                break
            except RuntimeError as e:
                if "answered 404" not in str(e):                # refused or busy: leave the rest for the next poll
                    log.warning("m365: stored sign-ins not read again (%s)", e)
                    break
                state, src, st = None, "not recorded", {}      # gone from the log: do not retry
            except OSError as e:                                # connection dropped: keep what is done so far
                log.warning("m365: stored sign-ins not read again (%s)", clean(str(e), 120))
                break
        raw = dict(a.raw or {})
        raw["facts"] = {**(raw.get("facts") or {}), "mfa_satisfied": state, "mfa_source": src,
                        "mfa_reread": True}
        raw["mfa"] = mfa_text(state, st)
        a.raw = raw
        done += 1
        db.commit()
    return done


def judge_successes(db: Session, items: list[dict], s: dict, now: datetime | None = None,
                    admins: set | None = None) -> list[dict]:
    """Record successful sign-ins in the per-account baseline and return the suspicious ones as alert rows (at most
    one per account, address and day). Each alert carries the facts it was judged on (raw.facts)."""
    now = now or datetime.now(UTC)
    succ = []
    for x in items:
        st = x.get("status") if isinstance(x.get("status"), dict) else {}
        ts, ip = _ts(x.get("createdDateTime")), _valid_ip(x.get("ipAddress"))
        acct = clean(x.get("userPrincipalName"), 256).lower()
        if ts is None or not ip or not acct or not x.get("id") or str(st.get("errorCode") or 0) != "0":
            continue
        succ.append((ts, acct, ip, x))
    if not succ:
        return []
    succ.sort(key=lambda r: r[0])
    accts = sorted({r[1] for r in succ})
    seen: dict[str, dict[str, list]] = defaultdict(dict)
    for i in range(0, len(accts), 500):
        for row in db.execute(select(M365SigninSeen).where(M365SigninSeen.account.in_(accts[i:i + 500]))).scalars():
            seen[row.account][row.ip] = [row.country, row.first_seen, row.last_seen, row.successes]
    start = db.execute(select(func.min(M365SigninSeen.first_seen))).scalar_one_or_none()
    learning = start is None or now - start < LEARNING
    batch: dict[str, set] = defaultdict(set)
    for _, acct, ip, _x in succ:
        batch[ip].add(acct)
    org = org_addresses(db, s, batch)
    by_acct: dict[str, list] = defaultdict(list)
    by_ip: dict[str, list] = defaultdict(list)
    tried: dict[str, list] = defaultdict(list)
    for ts, ip, user, code, reason, country in db.execute(select(
            Alert.ts, Alert.src_ip, Alert.raw["user"].astext, Alert.raw["errorCode"].astext,
            Alert.raw["failureReason"].astext, Alert.raw["country"].astext).where(
            Alert.source == NAME, Alert.rule_groups.any("authentication_failed"),
            Alert.ts >= succ[0][0] - ATTACK_WINDOW, Alert.ts <= succ[-1][0])):
        u = str(user or "").lower()
        tried[u].append({"ts": ts, "src_ip": ip, "country": country, "code": int(code) if str(code).isdigit() else None,
                         "reason": reason, "org": ip in org})
        if ts < succ[0][0] - WINDOW:
            continue
        by_acct[u].append((ts, ip))
        if ip:
            by_ip[ip].append((ts, u))
    nev = never_use_patterns(s)
    from ..intel import Matcher
    matcher = Matcher.load(db)
    last: dict[str, tuple] = {}             # account -> (time, country) of its latest earlier success
    for acct, rows in seen.items():
        for country, _f, ls, _n in rows.values():
            if country and (acct not in last or ls > last[acct][0]):
                last[acct] = (ls, country)
    out: dict[str, dict] = {}
    for ts, acct, ip, x in succ:
        prior = seen[acct]
        loc = x.get("location") if isinstance(x.get("location"), dict) else {}
        country = clean(loc.get("countryOrRegion"), 8) or None
        countries = sorted({p[0] for p in prior.values() if p[0]})
        lo = ts - WINDOW
        own = [(t, a) for t, a in by_acct.get(acct, []) if lo <= t <= ts]
        sprayed = {u for t, u in by_ip.get(ip, []) if lo <= t <= ts}
        risk = str(x.get("riskLevelDuringSignIn") or "").lower()
        events = [clean(e, 48) for e in x.get("riskEventTypes_v2") or [] if e and str(e).lower() != "none"]
        org_why = org.why(ip)
        facts = {"failures_for_account_1h": len(own),
                 "failure_addresses_for_account": sorted({a for _, a in own if a})[:10],
                 "accounts_failing_from_address_1h": len(sprayed), "address_new_for_account": ip not in prior,
                 "countries_before": countries[:10], "organisation_address": org_why,
                 "risk_level": risk or None, "risk_events": events[:10], "baseline_learning": learning}
        attempt = account_pattern([f for f in tried.get(acct, []) if ts - ATTACK_WINDOW <= f["ts"] <= ts])
        mfa_ok, mfa_src = mfa_state(x)
        prev = last.get(acct)
        facts.update(attempts_on_account_24h=attempt, mfa_satisfied=mfa_ok, mfa_source=mfa_src, previous_success=(
            {"time": prev[0].isoformat(), "country": prev[1]} if prev else None))
        basis = []
        if is_never_use(acct, nev):
            basis.append(("neveruse", 12, "Microsoft 365 sign-in succeeded for an emergency (never-use) account"))
        if risk in ("medium", "high") or events:
            what = ("from an anonymising service (Tor or anonymous proxy)" if "anonymizedIPAddress" in events
                    else f"with an Entra ID risk detection ({', '.join(events) or risk + ' risk'})")
            basis.append(("risk", 12, f"Microsoft 365 sign-in succeeded {what}"))
        listed = matcher.match(ip) if not org_why else None
        facts["address_on_threat_list"] = bool(listed)
        if listed:
            basis.append(("listed", 12, f"Microsoft 365 sign-in succeeded from {ip}, an address on a threat list "
                                        f"({clean(getattr(listed, 'description', ''), 80) or 'known-bad address'})"))
        if not org_why and len(sprayed) >= SPRAY_ACCOUNTS:
            basis.append(("spray", 12, f"Microsoft 365 sign-in succeeded from {ip}, which failed for {len(sprayed)} "
                                       "different accounts in the hour before (password spraying)"))
        if not org_why and len(own) >= FAILS_FOR_ACCOUNT and ip not in prior:
            basis.append(("afterfail", 12, f"Microsoft 365 sign-in succeeded after {len(own)} failed sign-ins for "
                                           f"the same account within 1 hour, from an address new for it ({ip})"))
        if not org_why and attempt:
            lvl = 12 if mfa_ok is False else 10         # critical only when the record says no MFA was asked for
            said = "satisfied" if mfa_ok else "not recorded" if mfa_ok is None else "not satisfied"
            basis.append(("afterattack", lvl, "Microsoft 365 sign-in succeeded from an outside address after attempts "
                                              f"on the same account in 24 hours ({'; '.join(attempt)}), MFA {said}"))
        if not org_why and acct in (admins or set()):
            basis.append(("admin", 10, f"Microsoft 365 sign-in by a Global Administrator from an outside address "
                                       f"({ip}{', ' + country if country else ''})"))
        if (prev and country and prev[1] != country and timedelta(0) <= ts - prev[0] < TRAVEL and not org_why):
            mins = int((ts - prev[0]).total_seconds() // 60)
            basis.append(("travel", 10, f"Microsoft 365 sign-ins for one account from {prev[1]} and {country} "
                                        f"{mins} minutes apart (impossible travel, or a VPN)"))
        if not org_why and not learning and prior and country and country not in countries:
            basis.append(("newcountry", 10, f"Microsoft 365 sign-in succeeded from a country new for that account "
                                            f"({country}, before: {', '.join(countries[:5])})"))
        if country:
            last[acct] = (ts, country)
        p = prior.get(ip)
        prior[ip] = [country or (p[0] if p else None), min(p[1], ts) if p else ts, max(p[2], ts) if p else ts,
                     (p[3] if p else 0) + 1]
        if not basis:
            continue
        basis.sort(key=lambda b: -b[1])
        ids = [b[0] for b in basis]
        # One alert per account, address, day and set of reasons: a later sign-in of the same day that is suspicious
        # for a new reason (a risk detection, attempts on the account) is its own alert, not dropped as a repeat.
        key = f"signin-ok:{lan.external_id(acct, ip, ts.date().isoformat(), *sorted(ids))}"
        level = max(b[1] for b in basis)
        if key in out and out[key]["level"] >= level:
            continue
        st = x.get("status") if isinstance(x.get("status"), dict) else {}
        out[key] = {
            "source": NAME, "external_id": key, "ts": ts, "level": level, "severity": _sev(level),
            "rule_id": f"m365-signin-{ids[0]}", "rule_description": clean(basis[0][2], 300),
            "rule_groups": ["m365", "signin", "authentication_success", *(f"basis_{b}" for b in ids)],
            "mitre_ids": ["T1078", *(["T1110.003"] if "spray" in ids else []),
                          *(["T1110"] if {"afterfail", "afterattack"} & set(ids) else [])],
            "mitre_tactics": [], "agent_id": None, "agent_name": DEVICE, "agent_ip": None, "src_ip": ip,
            "location": clean(x.get("appDisplayName"), 300) or None,
            "raw": {"user": acct, "app": x.get("appDisplayName"), "client": x.get("clientAppUsed"), "errorCode": 0,
                    "country": country, "city": loc.get("city"), "mfa": mfa_text(mfa_ok, st),
                    "conditionalAccess": x.get("conditionalAccessStatus"), "signin_id": clean(x.get("id"), 64),
                    "basis": [{"id": b[0], "text": b[2]} for b in basis], "facts": facts},
        }
    _save_seen(db, seen, {(a, ip) for _, a, ip, _x in succ}, now)
    return list(out.values())


def _save_seen(db: Session, seen: dict, keys: set, now: datetime) -> None:
    rows = [{"account": a, "ip": ip, "country": seen[a][ip][0], "first_seen": seen[a][ip][1],
             "last_seen": seen[a][ip][2], "successes": seen[a][ip][3]} for a, ip in sorted(keys)]
    for i in range(0, len(rows), 1000):
        stmt = insert(M365SigninSeen).values(rows[i:i + 1000])
        db.execute(stmt.on_conflict_do_update(index_elements=["account", "ip", "customer_id"], set_={
            "country": func.coalesce(stmt.excluded.country, M365SigninSeen.country),
            "first_seen": func.least(M365SigninSeen.first_seen, stmt.excluded.first_seen),
            "last_seen": func.greatest(M365SigninSeen.last_seen, stmt.excluded.last_seen),
            "successes": stmt.excluded.successes}))
    db.execute(delete(M365SigninSeen).where(M365SigninSeen.last_seen < now - KEEP_SEEN))


# -- Graph -------------------------------------------------------------------------------------------------------------

def _token_for(creds: dict, s: dict, fresh: bool = False, scope: str = GRAPH_SCOPE) -> str:
    tenant, client = str(s.get("tenant_id") or "").lower(), str(s.get("client_id") or "").lower()
    secret = creds.get("client_secret") or ""
    if not (_GUID.match(tenant) and _GUID.match(client) and secret):
        raise PermissionError("Enter the tenant ID, the application (client) ID and the client secret")
    cache = _token if scope == GRAPH_SCOPE else _tokens.setdefault(scope, {"value": None, "until": 0.0, "key": None})
    key = (tenant, client, secret[:6])
    if not fresh and cache["value"] and cache["key"] == key and time.monotonic() < cache["until"]:
        return cache["value"]
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client, "client_secret": secret,
                                   "scope": scope}).encode()
    status, data = http("POST", f"{LOGIN}/{tenant}/oauth2/v2.0/token",
                        {"Content-Type": "application/x-www-form-urlencoded"}, body)
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        doc = {}
    if status != 200 or not doc.get("access_token"):
        code = str(doc.get("error_codes") or doc.get("error") or status)
        raise PermissionError(f"Entra ID refused the app sign-in ({code}): check the tenant ID, client ID and that "
                              "the client secret has not expired")
    cache.update(value=doc["access_token"], key=key, until=time.monotonic() + int(doc.get("expires_in", 3600)) - 300)
    return cache["value"]


class NotPermitted(RuntimeError):
    """The app lacks a permission or the tenant a licence for this API: skipped, the rest still runs."""


def _get(token: str, url: str) -> dict:
    if not url.startswith((GRAPH + "/", GRAPH_BETA + "/")):
        raise RuntimeError("unexpected Graph link")
    status, data = http("GET", url, {"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"})
    if status in (401, 403):
        try:
            msg = (json.loads(data).get("error") or {}).get("message", "")
        except ValueError:
            msg = ""
        # A token issued before admin consent carries no roles until it expires: fetch a new one next time
        _token["value"] = None
        path = urllib.parse.urlsplit(url).path.removeprefix("/v1.0").removeprefix("/beta")
        raise NotPermitted(f"{status} on {path}: {clean(msg, 160)}")
    if status == 429:
        raise RuntimeError("Microsoft Graph rate limit (429): will retry")
    if status != 200:
        try:
            why = clean((json.loads(data).get("error") or {}).get("message", ""), 200)
        except (ValueError, AttributeError):
            why = ""
        raise RuntimeError(f"Microsoft Graph answered {status} for {urllib.parse.urlsplit(url).path}"
                           + (f": {why}" if why else ""))
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        raise RuntimeError("Microsoft Graph sent an answer that is not JSON") from None
    if not isinstance(doc, dict):
        raise RuntimeError("Microsoft Graph sent an unexpected answer")
    return doc


def _list(token: str, path: str, params: dict, pages: int = MAX_PAGES, base: str = GRAPH) -> list[dict]:
    url, out = f"{base}{path}?{urllib.parse.urlencode(params, safe='$/,')}", []
    for _ in range(pages):
        doc = _get(token, url)
        out += [x for x in doc.get("value") or [] if isinstance(x, dict)]
        url = doc.get("@odata.nextLink")
        if not url:
            break
    return out


def posture(token: str) -> dict:
    """Identity posture snapshot. Each part is independent: a missing permission or licence is reported, not fatal."""
    out: dict[str, Any] = {"at": datetime.now(UTC).isoformat(), "missing": []}

    def part(name: str, fn):
        try:
            out[name] = fn()
        except NotPermitted as e:
            out["missing"].append(f"{name}: {e}")

    def defaults():
        return bool(_get(token, f"{GRAPH}/policies/identitySecurityDefaultsEnforcementPolicy").get("isEnabled"))

    def ca():
        pols = _list(token, "/identity/conditionalAccess/policies", {}, pages=3)
        on = [p for p in pols if p.get("state") == "enabled"]

        def grants(p):
            return set(((p.get("grantControls") or {}).get("builtInControls")) or [])

        def users(p):
            return set((((p.get("conditions") or {}).get("users")) or {}).get("includeUsers") or [])

        def apps(p):
            return set(((p.get("conditions") or {}).get("clientAppTypes")) or [])
        def roles_in(p):
            return set((((p.get("conditions") or {}).get("users")) or {}).get("includeRoles") or [])

        def limited_by_location(p):
            locs = ((p.get("conditions") or {}).get("locations")) or {}
            return "All" in (locs.get("includeLocations") or []) and bool(locs.get("excludeLocations"))
        return {"total": len(pols), "enabled": len(on),
                "report_only": sum(p.get("state") == "enabledForReportingButNotEnforced" for p in pols),
                "mfa_all_users": any("mfa" in grants(p) and "All" in users(p) for p in on),
                "blocks_legacy_auth": any("block" in grants(p) and apps(p) & {"exchangeActiveSync", "other"}
                                          for p in on),
                # Directory sync accounts cannot do MFA: they should be blocked outside the sync server's address
                "sync_restricted": any("block" in grants(p) and SYNC_ROLE in roles_in(p) and limited_by_location(p)
                                       for p in on)}

    def mfa():
        rows = _list(token, "/reports/authenticationMethods/userRegistrationDetails", {"$top": "999"}, pages=20)
        members = [r for r in rows if r.get("userType", "member") == "member"]
        admins = [r for r in members if r.get("isAdmin")]
        return {"users": len(members), "without_mfa": sum(not r.get("isMfaRegistered") for r in members),
                "admins": len(admins),
                "admins_without_mfa": sorted(clean(r.get("userPrincipalName"), 128) for r in admins
                                             if not r.get("isMfaRegistered"))[:50],
                # per account, for alert titles ("has no MFA"); not shown as a list on the page
                "users_without_mfa": sorted(clean(r.get("userPrincipalName"), 256).lower() for r in members
                                            if not r.get("isMfaRegistered") and r.get("userPrincipalName"))[:20000]}

    def roles():
        rs = _list(token, "/directoryRoles", {"$expand": "members"}, pages=2)
        ga = next((r for r in rs if r.get("roleTemplateId") == "62e90394-69f5-4237-9190-012177145e10"), None)
        return {"global_admins": len((ga or {}).get("members") or []),
                "global_admin_upns": sorted(str(m.get("userPrincipalName")).lower() for m in (ga or {}).get("members")
                                            or [] if m.get("userPrincipalName"))[:50],
                "privileged_roles": {clean(r.get("displayName"), 64): len(r.get("members") or []) for r in rs
                                     if r.get("members")}}

    part("security_defaults", defaults)
    part("conditional_access", ca)
    part("mfa", mfa)
    part("roles", roles)
    return out


# -- Loop --------------------------------------------------------------------------------------------------------------

def ready(db: Session) -> bool:
    from .. import integrations
    s = _settings(db)
    # Only the sign-in and Graph hosts are needed; manage.office.com (mailbox and SharePoint activity) is optional
    state = integrations.egress_state(db, BASE_HOSTS)
    return bool(_GUID.match(str(s.get("tenant_id") or "").lower())) and all(v == "approved" for v in state.values())


def poll(db: Session, creds: dict) -> dict:
    s = _settings(db)
    try:
        token = _token_for(creds, s)
    except ServiceError as e:
        raise RuntimeError(str(e)) from None
    prev = db.get(ConnectorStatus, NAME)
    pd = (prev.detail or {}) if prev else {}
    cursors = dict(pd.get("cursors") or {})
    floor = datetime.now(UTC) - BACKFILL
    new, read, skipped = 0, 0, []
    feeds = [
        ("alerts", "/security/alerts_v2", "createdDateTime", normalise_alert, ""),
        ("risk", "/identityProtection/riskDetections", "detectedDateTime", normalise_risk, ""),
        ("signins", "/auditLogs/signIns", "createdDateTime", normalise_signin, " and status/errorCode ne 0"),
        ("audits", "/auditLogs/directoryAudits", "activityDateTime", normalise_audit, ""),
    ]
    for key, path, field, norm, extra in feeds:
        since = max(_ts(cursors.get(key)) or floor, floor - timedelta(days=1))
        try:
            items = _list(token, path, {"$filter": f"{field} ge {_iso(since)}{extra}", "$top": "500"
                                        if key in ("signins", "audits") else "100"})
        except NotPermitted as e:
            skipped.append(f"{key}: {e}")
            continue
        except ServiceError as e:
            raise RuntimeError(str(e)) from None
        read += len(items)
        rows = [r for r in (norm(x) for x in items) if r]
        if key == "signins":
            org = org_addresses(db, s)
            nev = never_use_patterns(s)
            for r in rows:
                if r["src_ip"] in org:
                    r["rule_groups"].append("org_address")
                if is_never_use(r["raw"].get("user"), nev):
                    r["rule_groups"].append("never_use_account")
                    r.update(level=10, severity=_sev(10), rule_id="m365-signin-neveruse",
                             rule_description=f"Sign-in attempt on an emergency (never-use) Microsoft 365 account "
                                              f"failed: {r['raw']['reason']}")
        new += lan.store_alerts(db, list({r["external_id"]: r for r in rows}.values()))
        db.commit()
        stamps = [t for t in (_ts(x.get(field)) for x in items) if t]
        if stamps:
            cursors[key] = (max(stamps) + timedelta(seconds=1)).isoformat()
    if not any(x.startswith("signins") for x in skipped):
        # Successful sign-ins: all of them feed the per-account baseline; only suspicious ones become alerts
        since = max(_ts(cursors.get("successes")) or floor, floor)
        try:
            flt = {"$filter": f"createdDateTime ge {_iso(since)} and status/errorCode eq 0", "$top": "1000"}
            items = None
            for params in ({**flt, "$select": SUCCESS_SELECT_BETA}, flt):     # second try: every field, no $select
                try:
                    items = _list(token, "/auditLogs/signIns", params, pages=20, base=GRAPH_BETA)
                    break
                except NotPermitted:
                    raise
                except RuntimeError as e:
                    log.warning("m365: beta sign-in log not read (%s)", e)
            if items is None:                   # beta refused or changed: v1.0 still gives everything but MFA
                log.warning("m365: sign-ins read from v1.0; MFA will show as not recorded")
                items = _list(token, "/auditLogs/signIns", {**flt, "$select": SUCCESS_SELECT}, pages=20)
            read += len(items)
            admins = set(((pd.get("posture") or {}).get("roles") or {}).get("global_admin_upns") or [])
            new += lan.store_alerts(db, judge_successes(db, items, s, admins=admins))
            db.commit()
            stamps = [t for t in (_ts(x.get("createdDateTime")) for x in items) if t]
            if stamps:
                cursors["successes"] = (max(stamps) + timedelta(seconds=1)).isoformat()
            backfill_mfa(db, token)
        except (NotPermitted, ServiceError) as e:
            db.rollback()
            log.warning("m365: success check skipped: %s", e)
    if len(skipped) == len(feeds):
        raise PermissionError("the app may read none of: security alerts, risk detections, sign-in logs, audit "
                              "logs. Grant the permissions (admin consent) listed on the card. "
                              + "; ".join(skipped)[:300])
    activity = pd.get("activity") or {}
    retry_at = _ts(activity.get("retry_at")) if activity.get("state") == "retrying" else None
    who = scope_of(db)
    if (who not in _last_activity or time.monotonic() - _last_activity[who] >= ACTIVITY_EVERY) and \
            (retry_at is None or datetime.now(UTC) >= retry_at):
        _last_activity[who] = time.monotonic()
        activity, added = _activity(db, creds, s, token, cursors, pd)
        new += added
    detail: dict[str, Any] = {"new_alerts": new, "items_read": read, "cursors": cursors, "skipped": skipped,
                              "last_poll": datetime.now(UTC).isoformat(), "tenant": s.get("tenant_id"),
                              "activity": activity}
    if who not in _last_posture or time.monotonic() - _last_posture[who] >= POSTURE_EVERY:
        try:
            detail["posture"] = posture(token)
            _last_posture[who] = time.monotonic()
            new += lan.store_alerts(db, posture_changes(pd.get("posture") or {}, detail["posture"]))
            db.commit()
        except ServiceError as e:
            log.warning("m365: posture skipped: %s", e)
    if "posture" not in detail and pd.get("posture"):
        detail["posture"] = pd["posture"]
    lan.incidents_after(db, new)
    return detail


def _activity(db: Session, creds: dict, s: dict, graph_token: str, cursors: dict, pd: dict) -> tuple[dict, int]:
    """Mailbox and SharePoint / OneDrive activity (phase 2): optional, needs ActivityFeed.Read and the host
    manage.office.com approved. Its state is shown on the card; failures never stop the sign-in feeds."""
    from .. import integrations
    from . import m365_activity as act
    now = datetime.now(UTC)
    if integrations.egress_state(db, (act.MANAGE_HOST,)).get(act.MANAGE_HOST) != "approved":
        integrations.request_egress(db, (act.MANAGE_HOST,), "m365 connector")   # listed under Internet access
        db.commit()
        return {"state": "waiting", "message": f"approve {act.MANAGE_HOST} under Internet access",
                "at": now.isoformat()}, 0
    try:
        token = _token_for(creds, s, scope=act.SCOPE)
        own = set((pd.get("activity") or {}).get("domains") or [])
        if not own or not (pd.get("activity") or {}).get("domains_at") or \
                now - (_ts(pd["activity"]["domains_at"]) or now) > timedelta(hours=6):
            own = act.own_domains(lambda path: _get(graph_token, f"{GRAPH}{path}")) or own
            domains_at = now.isoformat()
        else:
            domains_at = pd["activity"]["domains_at"]
        if not own:
            own = {a.rsplit("@", 1)[-1] for a in db.execute(select(M365SigninSeen.account).distinct().limit(5000))
                   .scalars() if "@" in a}
        acur = dict(cursors.get("activity") or {})
        rows, info = act.poll(token, str(s.get("tenant_id")), acur, own, now)
        cursors["activity"] = acur
        added = lan.store_alerts(db, list({r["external_id"]: r for r in rows}.values()))
        db.commit()
        return {"state": "ok", "at": now.isoformat(), "alerts": added, **info, "domains": sorted(own)[:50],
                "domains_at": domains_at}, added
    except act.NotPermitted as e:
        _tokens.pop(act.SCOPE, None)
        return {"state": "no_permission", "message": str(e)[:300], "at": now.isoformat()}, 0
    except (act.Unavailable, ServiceError) as e:
        # Microsoft-side or network trouble: back off 5, 10, 20, 40, then 60 minutes; the card says when
        db.rollback()
        prev = pd.get("activity") or {}
        fails = int(prev.get("fails") or 0) + 1 if prev.get("state") == "retrying" else 1
        wait = min(ACTIVITY_EVERY * 2 ** (fails - 1), 3600)
        return {"state": "retrying", "message": str(e)[:300], "at": now.isoformat(), "fails": fails,
                "since": prev.get("since") if prev.get("state") == "retrying" else now.isoformat(),
                "retry_at": (now + timedelta(seconds=wait)).isoformat(), "enabled": prev.get("enabled"),
                "domains": prev.get("domains"), "domains_at": prev.get("domains_at")}, 0
    except (PermissionError, RuntimeError) as e:
        db.rollback()
        return {"state": "error", "message": str(e)[:200], "at": now.isoformat()}, 0


def connection_test(db: Session) -> tuple[bool, str, dict]:
    from .. import integrations
    from ..vault import VaultError, read_kv
    s = _settings(db)
    if not _GUID.match(str(s.get("tenant_id") or "").lower()):
        return False, "Enter the tenant ID (a GUID, Entra ID > Overview) first", {}
    state = integrations.egress_state(db, BASE_HOSTS)
    waiting = [h for h, v in state.items() if v != "approved"]
    if waiting:
        return False, ("Waiting for approval of internet access (Integrations, Internet access): "
                       + ", ".join(waiting)), {}
    try:
        creds = read_kv(integrations.vault_path(db, NAME))
    except VaultError as e:
        return False, str(e), {}
    try:
        token = _token_for(creds, s, fresh=True)      # always a new token: permissions granted since are included
    except (ServiceError, PermissionError, RuntimeError) as e:
        return False, str(e)[:480], {}
    try:
        org = _list(token, "/organization", {"$select": "displayName"}, pages=1)
    except (NotPermitted, ServiceError, RuntimeError):
        org = []                                      # the tenant name is only cosmetic
    name = clean((org[0] if org else {}).get("displayName"), 80) or "the tenant"
    checks, missing = [], []
    since = _iso(datetime.now(UTC) - timedelta(days=1))
    for label, path, params in (
            ("security alerts", "/security/alerts_v2", {"$top": "1"}),
            ("risk detections", "/identityProtection/riskDetections", {"$top": "1"}),
            ("sign-in logs", "/auditLogs/signIns", {"$top": "1", "$filter": f"createdDateTime ge {since}"}),
            ("Conditional Access", "/identity/conditionalAccess/policies", {"$top": "1"}),
            ("directory audit log", "/auditLogs/directoryAudits", {"$top": "1"})):
        try:
            _list(token, path, params, pages=1)
            checks.append(label)
        except NotPermitted as e:
            missing.append(f"{label} ({str(e)[:120]})")
        except (ServiceError, RuntimeError) as e:
            missing.append(f"{label} ({str(e)[:80]})")
    if not checks:
        return False, (f"Signed in to {name}, but the app may read nothing yet: grant the permissions on the card "
                       "and press Grant admin consent. " + "; ".join(missing))[:480], {}
    gap = f" Not readable (permission or licence missing): {', '.join(missing)}." if missing else ""
    return True, f"Connected to {name} read-only. Readable: {', '.join(checks)}.{gap}", {}


def evidence(alerts: list) -> dict | None:
    """Verified facts of the Microsoft 365 sign-ins in an incident: counts and one row per sign-in alert, only what
    the logs say (for the incident page and the AI, which must not add to it)."""
    rows = [a for a in alerts if a.source == NAME and "signin" in (a.rule_groups or [])]
    if not rows:
        return None
    fails = [a for a in rows if "authentication_failed" in (a.rule_groups or [])]
    oks = [a for a in rows if "authentication_success" in (a.rule_groups or [])]

    def acct(a):
        return str((a.raw or {}).get("user") or "").lower()
    return {
        "failed_signins": len(fails), "successful_signins_flagged": len(oks),
        "accounts": len({acct(a) for a in rows} - {""}),
        "addresses": sorted({a.src_ip for a in rows if a.src_ip})[:20],
        "countries": sorted({str((a.raw or {}).get("country")) for a in rows if (a.raw or {}).get("country")})[:20],
        "failure_reasons": dict(Counter(str((a.raw or {}).get("reason") or REASONS.get((a.raw or {}).get("errorCode"))
                                            or "other") for a in fails)),
        "lockouts": sum((a.raw or {}).get("errorCode") == 50053 for a in fails),
        "mfa_results": dict(Counter(str((a.raw or {}).get("mfa") or "not recorded") for a in rows)),
        "rows": [{"ts": a.ts.isoformat(), "account": (a.raw or {}).get("user"), "src_ip": a.src_ip,
                  "country": (a.raw or {}).get("country"),
                  "outcome": "succeeded" if a in oks else f"failed: {(a.raw or {}).get('reason') or 'other'}",
                  "mfa": (a.raw or {}).get("mfa"), "client": (a.raw or {}).get("client"),
                  "why_flagged": "; ".join(b.get("text", "") for b in (a.raw or {}).get("basis") or []) or None}
                 for a in sorted(rows, key=lambda a: a.ts, reverse=True)[:100]],
    }


def top_users(rows: list[Alert], n: int = 8) -> list[dict]:
    return [{"value": u, "count": c} for u, c in Counter(
        str((a.raw or {}).get("user")) for a in rows if (a.raw or {}).get("user")).most_common(n)]


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        return 0 if lan.healthy(NAME) else 1
    lan.loop(NAME, poll, connection_test, poll_seconds=120, ready=ready)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
