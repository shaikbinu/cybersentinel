# ruff: noqa: E501  (API paths and messages)
"""Google Cloud, read-only through the Google Cloud REST APIs. See cloud.py for what is kept.

Identity: a service account made for this, with a JSON key. The key signs a short-lived request for an access token
(RS256); the key file is kept in OpenBao only. What the service account may do is set by its roles, all read-only:

    Security Center Findings Viewer   on the organization, or on each project when Security Command Center is
                                      activated per project
    Compute Viewer                    on each project (firewall rules and machines)
    Logs Viewer                       on each project (admin activity audit logs)
    Recommender Viewer                on each project (saving recommendations)
    BigQuery Job User and BigQuery Data Viewer on the billing export, only when cost is wanted

Read, per project:
    Security Command Center   active findings: threats are shown as alerts (this is where Google reports SSH brute
                              force, with the Premium tier), misconfigurations and vulnerabilities as recommendations,
                              and the compliance standards each one belongs to
    Compute Engine            machines with a public address that any internet address can reach on a management or
                              database port. Firewall rules are evaluated as Google does: lowest priority number first,
                              deny before allow at the same priority, and only rules whose target covers the machine
    Cloud Logging             the last 48 hours of admin activity: access changed, firewall rules, service-account keys,
                              log exports removed, machine metadata changed, deletions
    Recommender               machine and disk saving recommendations
    BigQuery                  cost per day and service from the billing export table, when one is named on the card.
                              Google has no other API for cost. A query is a read; BigQuery bills it by bytes scanned

Google Cloud has no overall security score in its API, and user sign-ins are not in the project's logs (they are in
Google Workspace), so those two parts are not shown. Each part is independent: a missing role skips that part only.
"""

import base64
import json
import re
import urllib.parse
from collections import Counter
from datetime import UTC, datetime, timedelta

from . import providers
from .cloud import Skip, Unavailable
from .cloud_azure_soc import labels, open_ports
from .feeds import clean

PROJECT = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]$")
ORG = re.compile(r"^\d{6,20}$")
TABLE = re.compile(r"^[a-z][a-z0-9-]{4,28}[a-z0-9]\.[A-Za-z0-9_]{1,200}\.[A-Za-z0-9_]{1,200}$")
EMAIL = re.compile(r"^[a-z0-9-]{3,40}@[a-z0-9.-]{3,80}\.gserviceaccount\.com$")
HOSTS = ("oauth2.googleapis.com", "cloudresourcemanager.googleapis.com", "securitycenter.googleapis.com", "compute.googleapis.com",
         "logging.googleapis.com", "recommender.googleapis.com", "bigquery.googleapis.com")
OAUTH = "https://oauth2.googleapis.com/token"
SCOPE = "https://www.googleapis.com/auth/cloud-platform"       # what the account may do is limited by its read-only roles
MAX_PROJECTS = 10
MAX_ZONES = 4
ACTIVITY_HOURS = 48
DENIED_MANY = 10
SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
RECOMMENDERS = ("google.compute.instance.MachineTypeRecommender", "google.compute.instance.IdleResourceRecommender",
                "google.compute.disk.IdleResourceRecommender")
SUBTYPES = {"CHANGE_MACHINE_TYPE": "Rightsize machines", "STOP_VM": "Stop idle machines", "DELETE_DISK": "Delete unattached disks",
            "SNAPSHOT_AND_DELETE_DISK": "Delete unattached disks (keep a snapshot)"}
PRIORITY = {"P1": "high", "P2": "medium", "P3": "low", "P4": "low"}

# part of the audit log's method name (lower case) -> (what happened, severity). The first match is used.
WATCH = (
    ("createserviceaccountkey", "Service account key created", "high"),
    ("createserviceaccount", "Service account created", "medium"),
    ("storage.setiampermissions", "Bucket access changed", "medium"),
    ("setorgpolicy", "Organization policy changed", "medium"),
    ("setiampolicy", "Access changed (IAM policy set)", "medium"),
    ("firewalls.insert", "Firewall rule created", "medium"),
    ("firewalls.patch", "Firewall rule changed", "medium"),
    ("firewalls.update", "Firewall rule changed", "medium"),
    ("firewalls.delete", "Firewall rule deleted", "low"),
    ("deletesink", "Log export deleted", "high"),
    ("updatesink", "Log export changed", "medium"),
    ("deletelog", "Logs deleted", "high"),
    ("setmetadata", "Machine metadata changed (can add SSH keys)", "medium"),
    ("setcommoninstancemetadata", "Project metadata changed (can add SSH keys)", "medium"),
    ("instances.delete", "Machine deleted", "medium"),
    ("storage.buckets.delete", "Bucket deleted", "medium"),
)


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _tail(v: object) -> str:
    return clean(str(v or "").rstrip("/").rsplit("/", 1)[-1], 120)


def key(value: str) -> dict:
    """client_email, private_key (PEM) and project_id of a service-account key file. ValueError when it is not one."""
    from .cloud_oci import pem
    try:
        doc = json.loads(value)
    except ValueError:
        raise ValueError("paste the whole JSON key file of the service account, from { to }") from None
    if not isinstance(doc, dict) or doc.get("type") != "service_account":
        raise ValueError("this is not a service-account key file (its type must be service_account)")
    email = str(doc.get("client_email") or "").strip().lower()
    if not EMAIL.match(email):
        raise ValueError("the key file has no service-account email (client_email)")
    project = str(doc.get("project_id") or "").strip().lower()
    return {"type": "service_account", "client_email": email, "private_key": pem(str(doc.get("private_key") or "")),
            "project_id": project if PROJECT.match(project) else ""}


def projects(st: dict, k: dict) -> list[str]:
    """Project IDs to check: the ones named on the card, else the service account's own project."""
    named = [p.strip().lower() for p in str(st.get("projects") or "").split(",") if p.strip()]
    out = list(dict.fromkeys(named or ([k["project_id"]] if k.get("project_id") else [])))
    if not out or len(out) > MAX_PROJECTS or not all(PROJECT.match(p) for p in out):
        raise providers.ServiceError(f"enter the project IDs to check (at most {MAX_PROJECTS}, comma-separated), for example my-project-123456")
    return out


def token(creds: dict, http, now: datetime) -> tuple[str, dict]:
    """(access token, key details). The key signs a one-hour token request; a bad key stops the check here."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding, rsa
    try:
        k = key(creds.get("service_account_key") or "")
        private = serialization.load_pem_private_key(k["private_key"].encode(), password=None)
    except (ValueError, TypeError) as e:
        raise providers.ServiceError(f"the service-account key could not be read: {clean(str(e), 160)}") from None
    if not isinstance(private, rsa.RSAPrivateKey):
        raise providers.ServiceError("the service-account key is not an RSA key")

    def b64(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    at = int(now.timestamp())
    head = b64(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    claims = b64(json.dumps({"iss": k["client_email"], "scope": SCOPE, "aud": OAUTH, "iat": at, "exp": at + 3600}).encode())
    sig = b64(private.sign(f"{head}.{claims}".encode(), padding.PKCS1v15(), hashes.SHA256()))
    body = urllib.parse.urlencode({"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer", "assertion": f"{head}.{claims}.{sig}"}).encode()
    status, data = http("POST", OAUTH, headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    try:
        doc = _d(json.loads(data or b"{}"))
    except ValueError:
        doc = {}
    if status != 200 or not doc.get("access_token"):
        raise providers.ServiceError(f"Google refused the service-account key ({clean(doc.get('error_description') or doc.get('error') or status, 120)}): "
                                     "check that the key is still listed under the service account and that this server's clock is right")
    return str(doc["access_token"]), k


def _call(http, tok: str, method: str, url: str, payload: dict | None = None) -> dict:
    m = re.match(r"^https://([a-z0-9]+\.googleapis\.com)/", url)
    if not m or m.group(1) not in HOSTS:
        raise providers.ServiceError("unexpected Google Cloud link")
    headers = {"Authorization": f"Bearer {tok}"}
    body = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(payload).encode()
    try:
        status, data = http(method, url, headers=headers, body=body)
    except providers.ServiceError as e:
        if "size limit" in str(e):
            raise Skip("the answer was larger than the size limit") from None
        raise
    try:
        doc = _d(json.loads(data or b"{}"))
    except ValueError:
        doc = {}
    if status == 200:
        return doc
    err = _d(doc.get("error"))
    why = clean(err.get("message"), 200)
    reasons = {str(_d(x).get("reason")) for x in err.get("details") or []}
    api = m.group(1).split(".")[0]
    if "SERVICE_DISABLED" in reasons or "has not been used in project" in why or "it is disabled" in why:
        raise Unavailable(f"the {api} API is not enabled in the project (APIs & Services, Enable APIs)")
    if status in (401, 403):
        e = Skip(f"not allowed ({clean(err.get('status'), 40) or status}): the service account is missing a role on the card")
    elif status == 429:
        e = Skip("Google Cloud rate limit (429): the next check tries again")
    else:
        e = Skip(f"Google Cloud answered {status} ({clean(err.get('status'), 40) or 'error'}{': ' + why[:160] if why else ''})")
    e.why = why
    raise e


def _pages(http, tok: str, url: str, pages: int = 6) -> list[dict]:
    """Every page of a GET list, as the raw answers."""
    out, nxt = [], None
    for _ in range(pages):
        doc = _call(http, tok, "GET", url + (f"&pageToken={urllib.parse.quote(str(nxt), safe='')}" if nxt else ""))
        out.append(doc)
        nxt = doc.get("nextPageToken")
        if not nxt:
            break
    return out


def _project(http, tok: str, pid: str) -> tuple[str, str]:
    doc = _call(http, tok, "GET", f"https://cloudresourcemanager.googleapis.com/v1/projects/{pid}")
    return clean(doc.get("name"), 80) or pid, "Enabled" if str(doc.get("lifecycleState") or "ACTIVE") == "ACTIVE" else clean(doc.get("lifecycleState"), 20)


# -- Security Command Center ------------------------------------------------------------------------------------------

def _title(category: object) -> str:
    """OPEN_FIREWALL -> Open firewall. A category already written as words is kept."""
    text = clean(category, 160)
    if not text:
        return "Security Command Center finding"
    if text != text.upper():
        return text
    text = text.replace("_", " ").lower()
    return text[:1].upper() + text[1:]


def _scc(http, tok: str, parent: str) -> list[dict]:
    q = urllib.parse.urlencode({"filter": 'state="ACTIVE" AND NOT mute="MUTED"', "pageSize": "500"})
    try:
        docs = _pages(http, tok, f"https://securitycenter.googleapis.com/v1/{parent}/sources/-/findings?{q}")
    except Unavailable:
        raise
    except Skip as e:
        why = getattr(e, "why", "").lower()
        if "not activated" in why or "not enabled" in why or "onboard" in why:
            raise Unavailable(f"Security Command Center is not active for {parent}") from None
        raise
    return [r for d in docs for r in d.get("listFindingsResults") or [] if isinstance(r, dict)]


# -- Network -----------------------------------------------------------------------------------------------------------

def _network(http, tok: str, project: str) -> dict:
    base = f"https://compute.googleapis.com/compute/v1/projects/{project}"
    firewalls = [f for d in _pages(http, tok, f"{base}/global/firewalls?maxResults=500") for f in d.get("items") or [] if isinstance(f, dict)]
    rules = []
    for f in firewalls:
        if str(f.get("direction") or "INGRESS").upper() != "INGRESS" or f.get("disabled") is True:
            continue
        if not any(str(r) in ("0.0.0.0/0", "::/0") for r in f.get("sourceRanges") or []):
            continue
        ranges: list[str] = []
        for entry in f.get("allowed") or f.get("denied") or []:
            proto = str(_d(entry).get("IPProtocol")).lower()
            if proto == "all":
                ranges = ["*"]
                break
            if proto in ("tcp", "6"):
                ranges += [str(p) for p in _d(entry).get("ports") or ["*"]]
        if ranges:
            rules.append({"name": clean(f.get("name"), 80) or "rule", "allow": bool(f.get("allowed")), "priority": int(_num(f.get("priority") if f.get("priority") is not None else 1000)),
                          "ranges": ranges, "network": _tail(f.get("network")), "tags": {str(t) for t in f.get("targetTags") or []},
                          "accounts": {str(a) for a in f.get("targetServiceAccounts") or []}})
    rules.sort(key=lambda r: (r["priority"], r["allow"]))        # lowest number first; deny before allow at the same priority
    exposed, public, zones, used = [], 0, set(), Counter()
    for d in _pages(http, tok, f"{base}/aggregated/instances?maxResults=500"):
        for zone, group in _d(d.get("items")).items():
            for i in _d(group).get("instances") or []:
                i = _d(i)
                zones.add(_tail(zone))
                tags = {str(t) for t in _d(i.get("tags")).get("items") or []}
                accounts = {str(_d(a).get("email")) for a in i.get("serviceAccounts") or []}
                for nic in i.get("networkInterfaces") or []:
                    ips = [clean(_d(a).get("natIP"), 45) for a in _d(nic).get("accessConfigs") or [] if _d(a).get("natIP")]
                    if not ips or str(i.get("status") or "").upper() == "TERMINATED":
                        continue
                    public += 1
                    applies = [r for r in rules if r["network"] == _tail(_d(nic).get("network"))
                               and ((not r["tags"] and not r["accounts"]) or r["tags"] & tags or r["accounts"] & accounts)]
                    used.update(r["name"] for r in applies)
                    ports = open_ports(applies)
                    if ports:
                        exposed.append({"vm": clean(i.get("name"), 80) or "machine", "ip": ", ".join(ips[:3]), "ports": labels(ports), "account": project})
    listed = []
    for r in rules:
        ports = open_ports([r]) if r["allow"] else {}
        if ports:
            listed.append({"nsg": r["network"], "rule": r["name"], "ports": labels(ports), "account": project, "attached": used[r["name"]]})
    return {"exposed": exposed, "rules": listed, "nsgs": len(firewalls), "public": public, "zones": sorted(zones)}


# -- Admin activity ----------------------------------------------------------------------------------------------------

def _activity(http, tok: str, pids: list[str], now: datetime) -> list[dict]:
    since = (now - timedelta(hours=ACTIVITY_HOURS)).strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"resourceNames": [f"projects/{p}" for p in pids], "orderBy": "timestamp desc", "pageSize": 500,
            "filter": f'logName:"cloudaudit.googleapis.com%2Factivity" AND timestamp>="{since}"'}
    out, denied, nxt = [], Counter(), None
    for _ in range(4):
        doc = _call(http, tok, "POST", "https://logging.googleapis.com/v2/entries:list", {**body, **({"pageToken": nxt} if nxt else {})})
        for e in doc.get("entries") or []:
            pp = _d(_d(e).get("protoPayload"))
            who = clean(_d(pp.get("authenticationInfo")).get("principalEmail"), 120) or "unknown"
            code = int(_num(_d(pp.get("status")).get("code")))
            if code == 7:
                denied[who] += 1
            if code:
                continue
            method = str(pp.get("methodName") or "").lower()
            hit = next((w for w in WATCH if w[0] in method), None)
            if hit:
                out.append({"time": clean(_d(e).get("timestamp"), 40) or now.isoformat(), "what": hit[1], "severity": hit[2], "caller": who,
                            "ip": clean(_d(pp.get("requestMetadata")).get("callerIp"), 45) or None, "resource": _tail(pp.get("resourceName")) or None,
                            "account": clean(_d(_d(_d(e).get("resource")).get("labels")).get("project_id"), 40) or pids[0]})
        nxt = doc.get("nextPageToken")
        if not nxt:
            break
    out += [{"time": now.isoformat(), "what": f"{n} operations refused for lack of permission", "severity": "medium", "caller": who,
             "ip": None, "resource": None, "account": pids[0]} for who, n in denied.items() if n >= DENIED_MANY]
    return sorted(sorted(out, key=lambda x: x["time"], reverse=True), key=lambda x: -RANK[x["severity"]])[:100]


# -- Cost and savings --------------------------------------------------------------------------------------------------

def _cost(http, tok: str, table: str, pids: list[str], now: datetime) -> dict:
    if not TABLE.match(table):
        raise Skip("the billing export table on the card is not written as project.dataset.table")
    this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    prev = (this - timedelta(days=1)).replace(day=1)
    # the table name is checked above and every value is a query parameter
    columns = "service.description AS s, FORMAT_TIMESTAMP('%Y-%m-%d', usage_start_time) AS d, currency AS c, SUM(cost) + SUM(IFNULL((SELECT SUM(x.amount) FROM UNNEST(credits) x), 0)) AS a"
    sql = f"SELECT {columns} FROM `{table}` WHERE usage_start_time >= @since AND project.id IN UNNEST(@projects) GROUP BY s, d, c"  # noqa: S608
    doc = _call(http, tok, "POST", f"https://bigquery.googleapis.com/bigquery/v2/projects/{table.split('.')[0]}/queries", {
        "query": sql, "useLegacySql": False, "timeoutMs": 40000, "maxResults": 10000, "parameterMode": "NAMED", "queryParameters": [
            {"name": "since", "parameterType": {"type": "TIMESTAMP"}, "parameterValue": {"value": prev.strftime("%Y-%m-%d 00:00:00+00:00")}},
            {"name": "projects", "parameterType": {"type": "ARRAY", "arrayType": {"type": "STRING"}}, "parameterValue": {"arrayValues": [{"value": p} for p in pids]}}]})
    if doc.get("jobComplete") is False:
        raise Skip("the cost query did not finish in time: the next check tries again")
    by: Counter = Counter()
    days: Counter = Counter()
    last, currency = 0.0, None
    for row in doc.get("rows") or []:
        cells = [_d(c).get("v") for c in _d(row).get("f") or []]
        if len(cells) < 4 or not re.fullmatch(r"\d{4}-\d\d-\d\d", str(cells[1])):
            continue
        amount = _num(cells[3])
        currency = currency or clean(cells[2], 3).upper() or None
        days[str(cells[1])] += amount
        if str(cells[1])[:7] == this.strftime("%Y-%m"):
            by[clean(cells[0], 80) or "Other"] += amount
        else:
            last += amount
    return {"currency": currency, "month_to_date": round(sum(by.values()), 2), "last_month": round(last, 2),
            "by_service": [{"name": n, "amount": round(v, 2)} for n, v in by.most_common(12) if v >= 0.005],
            "daily": [{"d": d, "amount": round(v, 2)} for d, v in sorted(days.items())][-62:]}


def _savings(http, tok: str, project: str, zones: list[str]) -> list[dict]:
    out = []
    for zone in zones[:MAX_ZONES]:
        for rec in RECOMMENDERS:
            url = f"https://recommender.googleapis.com/v1/projects/{project}/locations/{zone}/recommenders/{rec}/recommendations?pageSize=100"
            for x in _call(http, tok, "GET", url).get("recommendations") or []:
                x = _d(x)
                proj = _d(_d(x.get("primaryImpact")).get("costProjection"))
                cost = _d(proj.get("cost"))
                seconds = _num(str(proj.get("duration") or "2592000s").rstrip("s")) or 2592000
                monthly = -(_num(cost.get("units")) + _num(cost.get("nanos")) / 1e9) * 2592000 / seconds
                if str(_d(x.get("stateInfo")).get("state") or "ACTIVE") != "ACTIVE" or monthly <= 0:
                    continue
                sub = str(x.get("recommenderSubtype") or "")
                out.append({"title": SUBTYPES.get(sub, _title(sub) if sub else "Recommendation"), "impact": PRIORITY.get(str(x.get("priority"))),
                            "resource": _tail(_d(_d(x.get("content")).get("overview")).get("resourceName")) or None,
                            "detail": clean(x.get("description"), 160) or None, "account": project, "saving": round(monthly, 2),
                            "currency": clean(cost.get("currencyCode"), 3).upper() or None, "period": "month"})
    return out


# -- All projects ------------------------------------------------------------------------------------------------------

def collect(creds: dict, st: dict, http=None, now: datetime | None = None) -> dict:
    http = http or providers.http
    now = now or datetime.now(UTC)
    tok, k = token(creds, http, now)          # a bad key stops the check here
    pids = projects(st, k)
    org = str(st.get("organization") or "").strip()
    missing: list[str] = []
    unavailable: dict[str, str] = {"score": "Google Cloud gives no overall security score through its API: the open findings are the measure"}
    ok: set[str] = set()

    def part(key_: str, label: str, fn, *args):
        try:
            value = fn(http, tok, *args)
        except Unavailable as e:
            unavailable.setdefault(key_, str(e))
            return None
        except Skip as e:
            missing.append(f"{label}: {e}")
            return None
        ok.add(key_)
        return value

    def out(key_: str, value, empty=None):
        return value if key_ in ok else empty if key_ in unavailable else None

    accounts = []
    for p in pids:
        try:
            name, state = _project(http, tok, p)
        except Skip:                # the name is a nicety: the project ID is shown instead
            name, state = p, "Enabled"
        accounts.append({"id": p, "name": name, "state": state})
    names = {a["id"]: a["name"] for a in accounts}

    alerts, plans = [], []
    recs: dict[str, dict] = {}
    standards: dict[str, set] = {}
    failing: set[str] = set()
    for parent in ([f"organizations/{org}"] if ORG.match(org) else [f"projects/{p}" for p in pids]):
        rows = part("recommendations", f"Security Command Center ({parent})", _scc, parent)
        if rows is None:
            continue
        plans.append({"account": names.get(_tail(parent), parent), "name": "Security Command Center", "on": True, "tier": parent})
        for r in rows:
            f, res = _d(r.get("finding")), _d(r.get("resource"))
            cls = str(f.get("findingClass") or "").upper()
            sev = SEV.get(str(f.get("severity")).lower(), "low")
            where = clean(res.get("projectDisplayName"), 60) or names.get(_tail(parent), parent)
            if cls in ("SCC_ERROR", "OBSERVATION"):
                continue
            if cls == "THREAT":
                url = str(f.get("externalUri") or "")
                alerts.append({"id": _tail(f.get("name")), "title": _title(f.get("category")), "severity": sev, "status": "active",
                               "time": clean(f.get("eventTime") or f.get("createTime"), 40) or now.isoformat(),
                               "resource": clean(res.get("displayName"), 160) or _tail(f.get("resourceName")) or None, "account": where,
                               "url": url if url.startswith("https://console.cloud.google.com/") and len(url) <= 600 else None,
                               "description": clean(f.get("description"), 400) or None, "tactic": None})
                continue
            title = _title(f.get("category"))
            failing.add(str(f.get("resourceName") or f.get("name")))
            row = recs.setdefault(title, {"name": title, "severity": sev, "resources": 0, "accounts": set()})
            row["resources"] += 1
            row["accounts"].add(where)
            if RANK[sev] > RANK[row["severity"]]:
                row["severity"] = sev
            for c in f.get("compliances") or []:
                std = clean(f"{_d(c).get('standard') or ''} {_d(c).get('version') or ''}", 60)
                if std:
                    standards.setdefault(std, set()).update(str(i) for i in _d(c).get("ids") or [])
    if "recommendations" in unavailable and not plans:
        plans.append({"account": ", ".join(pids[:3]), "name": "Security Command Center", "on": False, "tier": "not active"})
        unavailable["alerts"] = unavailable["standards"] = unavailable["recommendations"]
    rec_rows = sorted(({**r, "accounts": sorted(r["accounts"])} for r in recs.values()), key=lambda r: (-RANK[r["severity"]], -r["resources"], r["name"]))

    net = {"exposed": [], "rules": [], "nsgs": 0, "public": 0}
    savings: list[dict] = []
    for p in pids:
        n = part("network", f"firewall rules ({p})", _network, p)
        if n:
            for field in ("exposed", "rules"):
                net[field] += n[field]
            net["nsgs"], net["public"] = net["nsgs"] + n["nsgs"], net["public"] + n["public"]
        savings += part("savings", f"saving recommendations ({p})", _savings, p, n["zones"] if n else []) or []
    activity = part("activity", "admin activity logs", _activity, pids, now)
    table = str(st.get("billing_table") or "").strip()
    if table:
        cost = part("cost", "cost (billing export in BigQuery)", _cost, table, pids, now)
    else:
        cost = None
        unavailable["cost"] = "name the billing export table on the card to show cost (Billing, Billing export, BigQuery export)"
    scc = "recommendations" in ok
    return {
        "accounts": accounts,
        "score": None,
        "controls": [],
        "recommendations": out("recommendations", rec_rows[:60], []),
        "rec_counts": dict(Counter(r["severity"] for r in rec_rows)),
        "plans": plans or None,
        "alerts": out("recommendations", sorted(sorted(alerts, key=lambda a: a["time"], reverse=True), key=lambda a: -RANK[a["severity"]])[:50], []),
        "cost": out("cost", cost),
        "savings": out("savings", sorted(savings, key=lambda a: -(a["saving"] or 0))[:30], []),
        "advisor_counts": {"Cost": len(savings)},
        "network": out("network", {**net, "exposed": net["exposed"][:100], "rules": sorted(net["rules"], key=lambda r: -r["attached"])[:100]}),
        "policy": ({"resources": len(failing), "policies": len(rec_rows), "assignments": None,
                    "standards": [{"name": n, "state": "Failed", "passed": None, "failed": len(ids), "account": ""} for n, ids in sorted(standards.items())][:30]}
                   if scc else out("recommendations", None, {"resources": 0, "policies": 0, "assignments": None, "standards": []})),
        "activity": out("activity", activity),
        "unavailable": unavailable,
        "missing": missing[:40],
    }


def test(creds: dict, st: dict) -> str:
    _, k = token(creds, providers.http, datetime.now(UTC))
    return f"Signed in to Google Cloud read-only as {k['client_email']}: project(s) {', '.join(projects(st, k))}"
