# ruff: noqa: E501  (API paths and messages)
"""Azure security checks that do not depend on a paid Defender plan. Read-only, with the same app as cloud_azure.

    network    which machines the internet can reach on management and database ports: network security group
               rules are evaluated the way Azure does (lowest priority number decides; a subnet group and a network
               card group must both allow), for every network card with a public address
    policy     Azure Policy: resources that do not comply, per assignment, and the regulatory compliance standards
    activity   the subscription's activity log of the last 48 hours: access granted, firewall rules changed, logging
               or protection removed, commands run on machines, resources deleted, and callers refused many times
    signins    Entra ID sign-in failures of the last 24 hours: password guessing against an account, one address
               trying many accounts (password spray), and a guessed password stopped only by MFA

network, policy and activity need the Reader role the app already has. signins is optional: it needs the Microsoft
Graph application permission AuditLog.Read.All (admin consent) and Entra ID P1 or P2 in that tenant. Each part is
independent: one that cannot be read is named on the page and the rest still runs.
"""

import urllib.parse
from collections import Counter
from datetime import datetime, timedelta

from . import cloud_azure as az
from .cloud import Skip, Unavailable
from .feeds import clean

GRAPH = "https://graph.microsoft.com"
ACTIVITY_HOURS = 48
SIGNIN_HOURS = 24
PORTS = {22: "SSH", 3389: "RDP", 5985: "WinRM", 5986: "WinRM", 23: "Telnet", 5900: "VNC", 21: "FTP", 445: "SMB",
         135: "RPC", 139: "NetBIOS", 1433: "SQL Server", 1521: "Oracle DB", 3306: "MySQL", 5432: "PostgreSQL",
         27017: "MongoDB", 6379: "Redis", 9200: "Elasticsearch", 2375: "Docker API"}
INTERNET = ("*", "internet", "any")

# activity log operation -> (what happened, severity)
WATCH = {
    "microsoft.authorization/elevateaccess/action": ("A Global Administrator took access to all subscriptions", "high"),
    "microsoft.authorization/roleassignments/write": ("Access granted (role assignment)", "medium"),
    "microsoft.authorization/roleassignments/delete": ("Access removed (role assignment)", "low"),
    "microsoft.authorization/roledefinitions/write": ("Custom role created or changed", "medium"),
    "microsoft.authorization/policyassignments/delete": ("Policy assignment removed", "medium"),
    "microsoft.authorization/policyexemptions/write": ("Policy exemption created", "medium"),
    "microsoft.network/networksecuritygroups/securityrules/write": ("Firewall rule created or changed", "medium"),
    "microsoft.network/networksecuritygroups/securityrules/delete": ("Firewall rule deleted", "low"),
    "microsoft.network/networksecuritygroups/write": ("Network security group created or changed", "medium"),
    "microsoft.network/networksecuritygroups/delete": ("Network security group deleted", "medium"),
    "microsoft.network/publicipaddresses/write": ("Public address created or changed", "low"),
    "microsoft.sql/servers/firewallrules/write": ("Database firewall rule changed", "medium"),
    "microsoft.security/pricings/write": ("Defender plan switched on or off", "medium"),
    "microsoft.insights/diagnosticsettings/delete": ("Logging removed (diagnostic setting deleted)", "high"),
    "microsoft.insights/activitylogalerts/delete": ("Activity log alert deleted", "medium"),
    "microsoft.compute/virtualmachines/runcommand/action": ("Command run on a virtual machine", "high"),
    "microsoft.compute/virtualmachines/extensions/write": ("Virtual machine extension installed (can reset passwords)", "medium"),
    "microsoft.compute/virtualmachines/delete": ("Virtual machine deleted", "medium"),
    "microsoft.compute/disks/beginaccess/action": ("Disk export link created", "high"),
    "microsoft.compute/snapshots/beginaccess/action": ("Snapshot export link created", "high"),
    "microsoft.keyvault/vaults/accesspolicies/write": ("Key Vault access changed", "medium"),
    "microsoft.keyvault/vaults/delete": ("Key Vault deleted", "medium"),
    "microsoft.storage/storageaccounts/delete": ("Storage account deleted", "medium"),
    "microsoft.storage/storageaccounts/regeneratekey/action": ("Storage account key regenerated", "medium"),
    "microsoft.resources/subscriptions/resourcegroups/delete": ("Resource group deleted", "medium"),
    "microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems/delete": ("Backup of a machine deleted", "high"),
}
DENIED_MANY = 10

GUESS = {50126, 50053, 50034, 50057, 50055}                 # stopped at the password
PAST_PASSWORD = {50074, 50076, 50079, 50158, 500121, 53003, 53004}    # password was right; MFA or a policy stopped it
GUESS_MANY, SPRAY_USERS, KNOWN_AFTER = 10, 5, 5


def _name(rid) -> str:
    return clean(str(rid or "").rstrip("/").rsplit("/", 1)[-1], 80)


# -- Network ------------------------------------------------------------------------------------------------------------

def _rules(nsg: dict) -> list[dict]:
    """Inbound rules of one group that apply to the whole internet, in the order Azure evaluates them."""
    out = []
    for r in az._d(nsg.get("properties")).get("securityRules") or []:
        p = az._d(az._d(r).get("properties"))
        if str(p.get("direction")).lower() != "inbound" or str(p.get("protocol")).lower() == "icmp":
            continue
        src = [str(x).lower() for x in [p.get("sourceAddressPrefix"), *(p.get("sourceAddressPrefixes") or [])] if x]
        if not any(s in INTERNET or s.endswith("/0") for s in src):
            continue
        ranges = [str(x) for x in [p.get("destinationPortRange"), *(p.get("destinationPortRanges") or [])] if x]
        out.append({"name": clean(az._d(r).get("name"), 80) or "rule", "allow": str(p.get("access")).lower() == "allow",
                    "priority": int(az._num(p.get("priority"))), "ranges": ranges})
    return sorted(out, key=lambda r: r["priority"])


def _covers(ranges: list[str], port: int) -> bool:
    for r in ranges:
        if r == "*":
            return True
        lo, _, hi = r.partition("-")
        try:
            if int(lo) <= port <= int(hi or lo):
                return True
        except ValueError:
            continue
    return False


def open_ports(rules: list[dict]) -> dict[int, str]:
    """Watched port -> the rule that lets the internet reach it (the first matching rule decides, allow or deny)."""
    out = {}
    for port in PORTS:
        hit = next((r for r in rules if _covers(r["ranges"], port)), None)
        if hit and hit["allow"]:
            out[port] = hit["name"]
    return out


def labels(ports) -> list[str]:
    ports = sorted(set(ports), key=list(PORTS).index)
    return ["all ports"] if len(ports) == len(PORTS) else [f"{PORTS[p]} ({p})" for p in ports]


def network(http, tok: str, base: str, account: str) -> dict:
    net = f"{base}/Microsoft.Network"
    nsgs = az._list(http, tok, f"{net}/networkSecurityGroups", "2023-09-01")
    nics = az._list(http, tok, f"{net}/networkInterfaces", "2023-09-01")
    pips = az._list(http, tok, f"{net}/publicIPAddresses", "2023-09-01")
    opened: dict[str, dict[int, str]] = {}
    subnet_nsg: dict[str, str] = {}
    rules = []
    for n in nsgs:
        nid = str(n.get("id") or "").lower()
        p = az._d(n.get("properties"))
        opened[nid] = open_ports(_rules(n))
        for s in p.get("subnets") or []:
            subnet_nsg[str(az._d(s).get("id") or "").lower()] = nid
        by_rule: dict[str, list[int]] = {}
        for port, rule in opened[nid].items():
            by_rule.setdefault(rule, []).append(port)
        rules += [{"nsg": clean(n.get("name"), 80), "rule": rule, "ports": labels(ports), "account": account,
                   "attached": len(p.get("subnets") or []) + len(p.get("networkInterfaces") or [])}
                  for rule, ports in by_rule.items()]
    addr = {str(x.get("id") or "").lower(): clean(az._d(x.get("properties")).get("ipAddress"), 45) for x in pips}
    exposed, public = [], 0
    for nic in nics:
        p = az._d(nic.get("properties"))
        ips, groups = [], {str(az._d(p.get("networkSecurityGroup")).get("id") or "").lower()}
        for c in p.get("ipConfigurations") or []:
            cp = az._d(az._d(c).get("properties"))
            pid = str(az._d(cp.get("publicIPAddress")).get("id") or "").lower()
            if pid:
                ips.append(addr.get(pid) or "public address")
            groups.add(subnet_nsg.get(str(az._d(cp.get("subnet")).get("id") or "").lower(), ""))
        if not ips:
            continue
        public += 1
        layers = [set(opened.get(g, {})) for g in groups if g]
        if not layers:              # no group at all: a standard public address is closed by default
            continue
        ports = set.intersection(*layers)       # the subnet's group and the card's group must both allow
        if ports:
            exposed.append({"vm": _name(az._d(p.get("virtualMachine")).get("id")) or clean(nic.get("name"), 80),
                            "ip": ", ".join(ips[:3]), "ports": labels(ports), "account": account})
    return {"exposed": exposed, "rules": rules, "nsgs": len(nsgs), "public": public}


# -- Policy -------------------------------------------------------------------------------------------------------------

def policy(http, tok: str, base: str, account: str) -> dict:
    doc = az._call(http, tok, "POST", f"{az.ARM}{base}/Microsoft.PolicyInsights/policyStates/latest/summarize?api-version=2019-10-01", b"")
    summary = next((x for x in doc.get("value") or [] if isinstance(x, dict)), {})
    res = az._d(summary.get("results"))
    rows = []
    for a in summary.get("policyAssignments") or []:
        r = az._d(az._d(a).get("results"))
        n = int(az._num(r.get("nonCompliantResources")))
        if n:
            rows.append({"name": _name(az._d(a).get("policyAssignmentId")), "resources": n,
                         "policies": int(az._num(r.get("nonCompliantPolicies"))), "account": account})
    return {"resources": int(az._num(res.get("nonCompliantResources"))), "policies": int(az._num(res.get("nonCompliantPolicies"))),
            "assignments": rows}


def standards(http, tok: str, base: str, account: str) -> list[dict]:
    out = []
    try:
        rows = az._list(http, tok, f"{base}/Microsoft.Security/regulatoryComplianceStandards", "2019-01-01-preview")
    except Skip as e:
        if "pricing bundle" in str(e) or "not supported" in str(e):     # no paid plan: Azure does not offer it, not a failure
            raise Unavailable("Azure offers regulatory compliance only with a paid Defender for Cloud plan on the subscription") from None
        raise
    for r in rows:
        p = az._d(r.get("properties"))
        if str(p.get("state")).lower() in ("unsupported", "none"):
            continue
        out.append({"name": clean(str(r.get("name") or "").replace("-", " "), 80), "state": clean(p.get("state"), 20),
                    "passed": int(az._num(p.get("passedControls"))), "failed": int(az._num(p.get("failedControls"))),
                    "account": account})
    return out


# -- Activity log -------------------------------------------------------------------------------------------------------

def activity(http, tok: str, base: str, account: str, now: datetime) -> list[dict]:
    since = (now - timedelta(hours=ACTIVITY_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    extra = ("&$filter=" + urllib.parse.quote(f"eventTimestamp ge '{since}'", safe="")
             + "&$select=eventTimestamp,operationName,status,subStatus,caller,resourceId,httpRequest,correlationId")
    rows = az._list(http, tok, f"{base}/Microsoft.Insights/eventtypes/management/values", "2015-04-01", extra, pages=15)
    out, seen, denied = [], set(), Counter()
    for e in rows:
        op = str(az._d(e.get("operationName")).get("value") or "").lower()
        status = str(az._d(e.get("status")).get("value") or "").lower()
        caller = clean(e.get("caller"), 120) or "unknown"
        key = (str(e.get("correlationId")), op, status)
        if not op or key in seen:
            continue
        seen.add(key)
        sub = str(az._d(e.get("subStatus")).get("value") or "").lower()
        if status == "failed" and ("forbidden" in sub or "unauthorized" in sub):
            denied[caller] += 1
        hit = WATCH.get(op)
        ts = az._when(e.get("eventTimestamp"))
        if status != "succeeded" or not hit or ts is None:
            continue
        out.append({"time": ts.isoformat(), "what": hit[0], "severity": hit[1], "caller": caller,
                    "ip": clean(az._d(e.get("httpRequest")).get("clientIpAddress"), 45) or None,
                    "resource": _name(e.get("resourceId")) or None, "account": account})
    out += [{"time": now.isoformat(), "what": f"{n} operations refused for lack of permission", "severity": "medium", "caller": who,
             "ip": None, "resource": None, "account": account} for who, n in denied.items() if n >= DENIED_MANY]
    return out


# -- Entra ID sign-in attacks -------------------------------------------------------------------------------------------

def signins(creds: dict, st: dict, http, now: datetime) -> dict:
    tok = az.token(creds, st, http, GRAPH + "/.default")
    since = (now - timedelta(hours=SIGNIN_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    url = f"{GRAPH}/v1.0/auditLogs/signIns?" + urllib.parse.urlencode(
        {"$filter": f"createdDateTime ge {since} and status/errorCode ne 0", "$top": "500"})
    rows: list[dict] = []
    for _ in range(6):
        status, data = http("GET", url, headers={"Authorization": f"Bearer {tok}"})
        doc = az._doc(data)
        if status != 200:
            code = clean(az._d(doc.get("error")).get("code"), 60) or str(status)
            if status in (401, 403):
                why = ("this tenant has no Entra ID P1 or P2 licence, which Microsoft requires for reading sign-in logs"
                       if "premium" in code.lower() else
                       "the app needs the Microsoft Graph application permission AuditLog.Read.All with admin consent, "
                       "and the tenant needs Entra ID P1 or P2")
                return {"available": False, "why": f"{why} ({code})", "failed": 0, "users": 0, "attacks": []}
            raise Skip(f"Microsoft Graph answered {status} ({code})")
        rows += [x for x in doc.get("value") or [] if isinstance(x, dict)]
        url = str(doc.get("@odata.nextLink") or "")
        if not url.startswith(GRAPH + "/"):
            break
    events = []
    for x in rows:
        code = int(az._num(az._d(x.get("status")).get("errorCode")))
        events.append({"user": clean(x.get("userPrincipalName"), 120).lower(), "ip": clean(x.get("ipAddress"), 45),
                       "time": clean(x.get("createdDateTime"), 40), "locked": code == 50053,
                       "country": clean(az._d(x.get("location")).get("countryOrRegion"), 2).upper(),
                       "stage": "guess" if code in GUESS else "past" if code in PAST_PASSWORD else ""})
    attacks, users = attacks_from(events)
    return {"available": True, "why": None, "failed": len(rows), "users": users, "attacks": attacks}


def attacks_from(events: list[dict]) -> tuple[list[dict], int]:
    """(attacks, accounts seen) from failed sign-ins of any cloud. Each event: user, ip, country, time, locked, and
    stage: "guess" (stopped at the password) or "past" (the password was right; MFA or a policy stopped it)."""
    users: dict[str, dict] = {}
    addresses: dict[str, dict] = {}
    for x in events:
        user, ip = x["user"], x["ip"]
        if not user:
            continue
        u = users.setdefault(user, {"guess": Counter(), "locked": 0, "past": set(), "last": ""})
        u["last"] = max(u["last"], x["time"])
        if x["stage"] == "guess":
            u["guess"][ip] += 1
            u["locked"] += bool(x.get("locked"))
            if ip:
                a = addresses.setdefault(ip, {"users": set(), "n": 0, "last": "", "country": ""})
                a["users"].add(user)
                a["n"] += 1
                a["last"] = max(a["last"], u["last"])
                a["country"] = a["country"] or x.get("country") or ""
        elif x["stage"] == "past" and ip:
            u["past"].add(ip)
    attacks = []
    for user, u in users.items():
        n = sum(u["guess"].values())
        known = sorted(ip for ip in u["past"] if u["guess"].get(ip, 0) >= KNOWN_AFTER)
        top = ", ".join(ip for ip, _ in u["guess"].most_common(3) if ip)
        if known:
            attacks.append({"kind": "password_known", "severity": "high", "subject": user, "time": u["last"], "count": n,
                            "title": f"The right password for {user} was entered from {known[0]} after {u['guess'][known[0]]} wrong ones; only MFA or a policy stopped the sign-in",
                            "detail": "the password may have been guessed: confirm with the user that this was them"})
        elif n >= GUESS_MANY:
            attacks.append({"kind": "guessing", "severity": "high" if u["locked"] or n >= 50 else "medium", "subject": user,
                            "time": u["last"], "count": n, "title": f"Password guessing against {user}: {n} failed sign-ins",
                            "detail": f"from {len(u['guess'])} address(es): {top}" + (f"; locked out {u['locked']} time(s)" if u["locked"] else "")})
    for ip, a in addresses.items():
        if len(a["users"]) >= SPRAY_USERS and a["n"] >= GUESS_MANY:
            attacks.append({"kind": "spray", "severity": "high", "subject": ip, "time": a["last"], "count": a["n"],
                            "title": f"Password spray from {ip}{' (' + a['country'] + ')' if a['country'] else ''}: {len(a['users'])} accounts tried",
                            "detail": f"{a['n']} failed sign-ins"})
    rank = {"high": 0, "medium": 1}
    return sorted(attacks, key=lambda a: (rank[a["severity"]], -a["count"]))[:30], len(users)
