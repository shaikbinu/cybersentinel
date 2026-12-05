"""Microsoft 365 / Entra ID connector (container cs-m365, module 8). Read-only: Microsoft Graph with an app
registration (client credentials) that has read-only application permissions:

- SecurityAlert.Read.All         Defender XDR / Microsoft 365 security alerts (alerts_v2)
- IdentityRiskEvent.Read.All     Entra ID Protection risk detections (needs Entra ID P2; skipped if not licensed)
- AuditLog.Read.All              sign-in logs (needs Entra ID P1) and MFA registration details
- Policy.Read.All                security defaults and Conditional Access policies (posture)
- Directory.Read.All             directory roles and their members (posture)

Every two minutes: new security alerts, risk detections and failed sign-ins (invalid password, unknown user, locked
out, disabled account) are stored as alerts; a successful sign-in from an address that failed in the last 24 hours is
kept as a level 12 alert. Every six hours: an identity posture snapshot (MFA registration, security defaults,
Conditional Access, Global Administrators) for the Identity Security page. User names are kept in the alert data,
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
from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from ..feeds import clean
from ..models import Alert, ConnectorStatus
from ..providers import ServiceError, http
from . import lan

log = logging.getLogger("cybersentinel.connectors.m365")
NAME = "m365"
LOGIN = "https://login.microsoftonline.com"
GRAPH = "https://graph.microsoft.com/v1.0"
BACKFILL = timedelta(hours=24)
MAX_PAGES = 10
POSTURE_EVERY = 6 * 3600
DEVICE = "Microsoft 365"
_GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_token: dict[str, Any] = {"value": None, "until": 0.0, "key": None}
_last_posture: list[float | None] = [None]

# Failed sign-ins worth keeping (Entra sign-in error codes); the rest (MFA prompts, "keep me signed in", expired
# sessions, Conditional Access interrupts) are routine.
FAIL_CODES = {
    50126: ("invalid user name or password", 5),
    50034: ("user account does not exist", 5),
    50053: ("account locked (smart lockout) or sign-in from a malicious address", 7),
    50057: ("account disabled", 5),
    50055: ("password expired", 3),
    53003: ("blocked by Conditional Access", 5),
}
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


def normalise_signin(s: dict) -> dict | None:
    """A failed sign-in with one of FAIL_CODES, or a successful one (kept only via keep_successes)."""
    ts = _ts(s.get("createdDateTime"))
    st = s.get("status") if isinstance(s.get("status"), dict) else {}
    try:
        code = int(st.get("errorCode") or 0)
    except (TypeError, ValueError):
        return None
    if ts is None or not s.get("id") or (code and code not in FAIL_CODES):
        return None
    loc = s.get("location") if isinstance(s.get("location"), dict) else {}
    raw = {"user": s.get("userPrincipalName"), "app": s.get("appDisplayName"), "client": s.get("clientAppUsed"),
           "errorCode": code, "reason": st.get("failureReason"), "country": loc.get("countryOrRegion"),
           "city": loc.get("city"), "userAgent": clean(s.get("userAgent"), 300),
           "conditionalAccess": s.get("conditionalAccessStatus")}
    if code:
        what, level = FAIL_CODES[code]
        rule, desc = f"m365-signin-{code}", f"Microsoft 365 sign-in failed: {what}"
        groups = ["m365", "signin", "authentication_failed"]
    else:
        level, rule, desc = 12, "m365-signin-ok", "Microsoft 365 sign-in succeeded"
        groups = ["m365", "signin", "authentication_success"]
    return {"source": NAME, "external_id": clean(f"signin:{s['id']}", 200), "ts": ts, "level": level,
            "severity": _sev(level), "rule_id": rule, "rule_description": desc, "rule_groups": groups,
            "mitre_ids": ["T1110"] if code in (50126, 50053) else [], "mitre_tactics": [],
            "agent_id": None, "agent_name": DEVICE, "agent_ip": None,
            "src_ip": clean(s.get("ipAddress"), 64) or None, "location": clean(s.get("appDisplayName"), 300) or None,
            "raw": raw}


# -- Graph -------------------------------------------------------------------------------------------------------------

def _token_for(creds: dict, s: dict, fresh: bool = False) -> str:
    tenant, client = str(s.get("tenant_id") or "").lower(), str(s.get("client_id") or "").lower()
    secret = creds.get("client_secret") or ""
    if not (_GUID.match(tenant) and _GUID.match(client) and secret):
        raise PermissionError("Enter the tenant ID, the application (client) ID and the client secret")
    key = (tenant, client, secret[:6])
    if not fresh and _token["value"] and _token["key"] == key and time.monotonic() < _token["until"]:
        return _token["value"]
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client, "client_secret": secret,
                                   "scope": "https://graph.microsoft.com/.default"}).encode()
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
    _token.update(value=doc["access_token"], key=key, until=time.monotonic() + int(doc.get("expires_in", 3600)) - 300)
    return _token["value"]


class NotPermitted(RuntimeError):
    """The app lacks a permission or the tenant a licence for this API: skipped, the rest still runs."""


def _get(token: str, url: str) -> dict:
    if not url.startswith(GRAPH + "/"):
        raise RuntimeError("unexpected Graph link")
    status, data = http("GET", url, {"Authorization": f"Bearer {token}", "ConsistencyLevel": "eventual"})
    if status in (401, 403):
        try:
            msg = (json.loads(data).get("error") or {}).get("message", "")
        except ValueError:
            msg = ""
        # A token issued before admin consent carries no roles until it expires: fetch a new one next time
        _token["value"] = None
        path = urllib.parse.urlsplit(url).path.removeprefix("/v1.0")
        raise NotPermitted(f"{status} on {path}: {clean(msg, 160)}")
    if status == 429:
        raise RuntimeError("Microsoft Graph rate limit (429): will retry")
    if status != 200:
        raise RuntimeError(f"Microsoft Graph answered {status} for {urllib.parse.urlsplit(url).path}")
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        raise RuntimeError("Microsoft Graph sent an answer that is not JSON") from None
    if not isinstance(doc, dict):
        raise RuntimeError("Microsoft Graph sent an unexpected answer")
    return doc


def _list(token: str, path: str, params: dict, pages: int = MAX_PAGES) -> list[dict]:
    url, out = f"{GRAPH}{path}?{urllib.parse.urlencode(params, safe='$/,')}", []
    for _ in range(pages):
        doc = _get(token, url)
        out += [x for x in doc.get("value") or [] if isinstance(x, dict)]
        url = doc.get("@odata.nextLink")
        if not url:
            break
    return out


def keep_successes(db: Session, token: str, since: datetime) -> list[dict]:
    """Successful sign-ins from the addresses with the most failures in the last 24 hours (at most 10 addresses)."""
    rows = db.execute(select(Alert.src_ip, func.count()).where(
        Alert.source == NAME, Alert.rule_groups.any("authentication_failed"), Alert.src_ip.is_not(None),
        Alert.ts >= datetime.now(UTC) - timedelta(hours=24)).group_by(Alert.src_ip)
        .order_by(func.count().desc()).limit(10)).all()
    out = []
    for ip, fails in rows:
        try:
            ip = str(ipaddress.ip_address(ip))       # only an address goes into the filter
        except ValueError:
            continue
        flt = f"createdDateTime ge {_iso(since)} and ipAddress eq '{ip}' and status/errorCode eq 0"
        for s in _list(token, "/auditLogs/signIns", {"$filter": flt, "$top": "50"}, pages=1):
            r = normalise_signin(s)
            if r and r["rule_id"] == "m365-signin-ok":
                r["rule_description"] = clean(f"Microsoft 365 sign-in succeeded from {ip} after {fails} failed "
                                              "sign-in(s) from that address in 24 hours", 300)
                out.append(r)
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
        return {"total": len(pols), "enabled": len(on),
                "report_only": sum(p.get("state") == "enabledForReportingButNotEnforced" for p in pols),
                "mfa_all_users": any("mfa" in grants(p) and "All" in users(p) for p in on),
                "blocks_legacy_auth": any("block" in grants(p) and apps(p) & {"exchangeActiveSync", "other"}
                                          for p in on)}

    def mfa():
        rows = _list(token, "/reports/authenticationMethods/userRegistrationDetails", {"$top": "999"}, pages=20)
        members = [r for r in rows if r.get("userType", "member") == "member"]
        admins = [r for r in members if r.get("isAdmin")]
        return {"users": len(members), "without_mfa": sum(not r.get("isMfaRegistered") for r in members),
                "admins": len(admins),
                "admins_without_mfa": sorted(clean(r.get("userPrincipalName"), 128) for r in admins
                                             if not r.get("isMfaRegistered"))[:50]}

    def roles():
        rs = _list(token, "/directoryRoles", {"$expand": "members"}, pages=2)
        ga = next((r for r in rs if r.get("roleTemplateId") == "62e90394-69f5-4237-9190-012177145e10"), None)
        return {"global_admins": len((ga or {}).get("members") or []),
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
    return bool(_GUID.match(str(s.get("tenant_id") or "").lower())) and integrations.egress_ready(db, NAME)[0]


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
    ]
    for key, path, field, norm, extra in feeds:
        since = max(_ts(cursors.get(key)) or floor, floor - timedelta(days=1))
        try:
            items = _list(token, path, {"$filter": f"{field} ge {_iso(since)}{extra}", "$top": "500"
                                        if key == "signins" else "100"})
        except NotPermitted as e:
            skipped.append(f"{key}: {e}")
            continue
        except ServiceError as e:
            raise RuntimeError(str(e)) from None
        read += len(items)
        rows = [r for r in (norm(x) for x in items) if r]
        new += lan.store_alerts(db, list({r["external_id"]: r for r in rows}.values()))
        db.commit()
        stamps = [t for t in (_ts(x.get(field)) for x in items) if t]
        if stamps:
            cursors[key] = (max(stamps) + timedelta(seconds=1)).isoformat()
    if not any(x.startswith("signins") for x in skipped):
        try:
            ok = keep_successes(db, token, _ts(pd.get("last_poll")) or floor)
            new += lan.store_alerts(db, ok)
            db.commit()
        except (NotPermitted, ServiceError) as e:
            log.warning("m365: success check skipped: %s", e)
    if len(skipped) == len(feeds):
        raise PermissionError("the app may read none of: security alerts, risk detections, sign-in logs. Grant the "
                              "permissions (admin consent) listed on the card. " + "; ".join(skipped)[:300])
    detail: dict[str, Any] = {"new_alerts": new, "items_read": read, "cursors": cursors, "skipped": skipped,
                              "last_poll": datetime.now(UTC).isoformat(), "tenant": s.get("tenant_id")}
    if _last_posture[0] is None or time.monotonic() - _last_posture[0] >= POSTURE_EVERY:
        try:
            detail["posture"] = posture(token)
            _last_posture[0] = time.monotonic()
        except ServiceError as e:
            log.warning("m365: posture skipped: %s", e)
    if "posture" not in detail and pd.get("posture"):
        detail["posture"] = pd["posture"]
    lan.incidents_after(db, new)
    return detail


def connection_test(db: Session) -> tuple[bool, str, dict]:
    from .. import integrations
    from ..vault import VaultError, read_kv
    s = _settings(db)
    if not _GUID.match(str(s.get("tenant_id") or "").lower()):
        return False, "Enter the tenant ID (a GUID, Entra ID > Overview) first", {}
    ok, why = integrations.egress_ready(db, NAME)
    if not ok:
        return False, why, {}
    try:
        creds = read_kv(f"connectors/{NAME}")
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
            ("Conditional Access", "/identity/conditionalAccess/policies", {"$top": "1"})):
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
