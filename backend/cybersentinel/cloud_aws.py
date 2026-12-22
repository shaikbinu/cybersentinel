# ruff: noqa: E501  (API names and messages)
"""Amazon Web Services, read-only through the AWS APIs. See cloud.py for what is kept.

Identity: an access key of an IAM user made for this, with the AWS-managed policies SecurityAudit and
AWSBillingReadOnlyAccess (both read-only). Every request is signed with the secret key (Signature Version 4); the
secret is kept in OpenBao only.

Read, per account:
    Security Hub     failed controls (recommendations), a score (controls passed), and the standards they belong to
    GuardDuty        active findings (alerts), per region. This is where AWS reports SSH and RDP brute force
    IAM, CloudTrail  basic protection: root user MFA, root access keys, password policy, a trail in all regions
    EC2              machines with a public address that any internet address can reach on a management or database
                     port (security group rules), per region
    CloudTrail       the last 48 hours of changes: access granted, firewall rules, logging or protection removed,
                     keys and users created, and console sign-in failures (password guessing, password spray)
    Cost Explorer    cost per day and service for this and last month. AWS charges 0.01 USD per request
    Cost Optimization Hub   saving recommendations (free, needs enrolling once)

Each part is independent: a missing permission skips that part only, and a service that is not switched on in the
account is said so on the page. The requests that only read but use POST are part of the read-only API.
"""

import hashlib
import hmac
import json
import re
import time
import urllib.parse
import xml.etree.ElementTree as ET  # noqa: S405  (DTDs and entities are refused before parsing, see _xml)
from collections import Counter
from datetime import UTC, datetime, timedelta

from . import providers
from .cloud import Skip, Unavailable
from .cloud_azure_soc import PORTS, attacks_from, labels
from .feeds import clean

KEY_ID = re.compile(r"^A[A-Z0-9]{15,127}$")
REGION = re.compile(r"^[a-z]{2}-[a-z]{4,12}-[1-9]$")
GLOBAL = "us-east-1"          # IAM, Cost Explorer and the console sign-in events live here
MAX_REGIONS = 4
ACTIVITY_HOURS = 48
SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "low"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
TRAIL = "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101."
DENIED = ("AccessDenied", "Client.UnauthorizedOperation", "UnauthorizedOperation", "AccessDeniedException")
DENIED_MANY = 10
REFUSED = ("SignatureDoesNotMatch", "InvalidClientTokenId", "UnrecognizedClientException", "AuthFailure",
           "InvalidSignatureException", "IncompleteSignature", "InvalidAccessKeyId")
ACTIONS = {"Rightsize": "Rightsize", "Stop": "Stop idle resources", "Delete": "Delete unused resources",
           "Upgrade": "Upgrade to a newer generation", "PurchaseSavingsPlans": "Buy a Savings Plan",
           "PurchaseReservedInstances": "Buy reserved capacity", "MigrateToGraviton": "Move to Graviton processors"}

# CloudTrail event name -> (what happened, severity)
WATCH = {
    "StopLogging": ("CloudTrail logging stopped", "high"), "DeleteTrail": ("CloudTrail trail deleted", "high"),
    "UpdateTrail": ("CloudTrail trail changed", "medium"), "PutEventSelectors": ("CloudTrail logging scope changed", "medium"),
    "DeleteDetector": ("GuardDuty switched off", "high"), "DisableSecurityHub": ("Security Hub switched off", "high"),
    "DeleteFlowLogs": ("Network flow logs deleted", "high"),
    "AuthorizeSecurityGroupIngress": ("Firewall rule added (security group)", "medium"),
    "RevokeSecurityGroupIngress": ("Firewall rule removed (security group)", "low"),
    "CreateUser": ("IAM user created", "medium"), "CreateAccessKey": ("Access key created", "medium"),
    "CreateLoginProfile": ("Console password set for a user", "medium"), "UpdateLoginProfile": ("Console password changed for a user", "medium"),
    "AttachUserPolicy": ("Access granted (policy attached to a user)", "medium"), "AttachRolePolicy": ("Access granted (policy attached to a role)", "medium"),
    "AttachGroupPolicy": ("Access granted (policy attached to a group)", "medium"), "PutUserPolicy": ("Access granted (inline policy on a user)", "medium"),
    "PutRolePolicy": ("Access granted (inline policy on a role)", "medium"), "UpdateAssumeRolePolicy": ("Role trust changed", "medium"),
    "DeactivateMFADevice": ("MFA removed from a user", "high"), "DeleteAccountPasswordPolicy": ("Password policy deleted", "medium"),
    "PutBucketPolicy": ("Bucket access changed (policy)", "medium"), "PutBucketAcl": ("Bucket access changed (ACL)", "medium"),
    "DeleteBucketPublicAccessBlock": ("Bucket public-access block removed", "high"), "PutBucketPublicAccessBlock": ("Bucket public-access block changed", "low"),
    "ModifySnapshotAttribute": ("Disk snapshot shared", "high"), "ModifyImageAttribute": ("Machine image shared", "high"),
    "ScheduleKeyDeletion": ("Encryption key scheduled for deletion", "high"), "DisableKey": ("Encryption key disabled", "high"),
    "SendCommand": ("Command run on machines (Systems Manager)", "high"), "StartSession": ("Shell session opened (Systems Manager)", "medium"),
    "TerminateInstances": ("Machine terminated", "medium"), "DeleteBucket": ("Bucket deleted", "medium"), "DeleteDBInstance": ("Database deleted", "medium"),
}


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def regions(st: dict) -> tuple[str, list[str]]:
    """(home region, every region to check: the home region first)."""
    home = str(st.get("region") or "").strip().lower()
    extra = [r.strip().lower() for r in str(st.get("regions") or "").split(",") if r.strip()]
    return home, list(dict.fromkeys([home, *extra]))


def hosts(st: dict) -> tuple[str, ...]:
    """The API hosts of the configured regions, for the egress approval."""
    home, every = regions(st)
    if not REGION.match(home) or len(every) > MAX_REGIONS or not all(REGION.match(r) for r in every):
        return ()
    out = [f"sts.{home}.amazonaws.com", "iam.amazonaws.com", f"securityhub.{home}.amazonaws.com"]
    out += [f"cloudtrail.{r}.amazonaws.com" for r in dict.fromkeys([home, GLOBAL])]
    for r in every:
        out += [f"guardduty.{r}.amazonaws.com", f"ec2.{r}.amazonaws.com"]
    out += [f"ce.{GLOBAL}.amazonaws.com", f"cost-optimization-hub.{GLOBAL}.amazonaws.com"]
    return tuple(dict.fromkeys(out))


def signer(creds: dict, st: dict):
    """A function (method, url, body, service, region, headers) -> request headers carrying the AWS signature."""
    key_id = str(st.get("access_key_id") or "").strip()
    secret = creds.get("secret_access_key") or ""
    if not (KEY_ID.match(key_id) and secret):
        raise providers.ServiceError("enter the access key ID and the secret access key")

    def sign(method: str, url: str, body: bytes | None, service: str, region: str, headers: dict, now: datetime | None = None) -> dict:
        u = urllib.parse.urlsplit(url)
        stamp = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
        signed = {**{k.lower(): v for k, v in headers.items()}, "host": u.netloc, "x-amz-date": stamp}
        names = sorted(signed)
        canonical = "\n".join([method, u.path or "/", u.query, "".join(f"{n}:{signed[n].strip()}\n" for n in names),
                               ";".join(names), hashlib.sha256(body or b"").hexdigest()])
        scope = f"{stamp[:8]}/{region}/{service}/aws4_request"
        to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()])
        key = ("AWS4" + secret).encode()
        for piece in (stamp[:8], region, service, "aws4_request"):
            key = hmac.new(key, piece.encode(), hashlib.sha256).digest()
        sig = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        return {**headers, "X-Amz-Date": stamp,
                "Authorization": f"AWS4-HMAC-SHA256 Credential={key_id}/{scope}, SignedHeaders={';'.join(names)}, Signature={sig}"}
    return sign


def _xml(data: bytes) -> ET.Element:
    if b"<!DOCTYPE" in data[:4096].upper() or b"<!ENTITY" in data.upper():
        raise Skip("AWS answered with a DTD or entity declaration: refused")
    try:
        root = ET.fromstring(data)  # noqa: S314  (no DTD or entities, checked above)
    except ET.ParseError:
        raise Skip("AWS answered something that is not XML") from None
    for el in root.iter():
        el.tag = el.tag.rsplit("}", 1)[-1]
    return root


def _fail(status: int, code: str, why: str) -> Skip:
    code = clean(code, 60).rsplit("#", 1)[-1] or str(status)
    if code in REFUSED:
        e = Skip(f"AWS refused the access key ({code}): check the key ID, the secret key and that this server's clock is right")
    elif status == 429 or "Throttl" in code or code in ("RequestLimitExceeded", "TooManyRequestsException", "LimitExceededException"):
        e = Skip(f"AWS rate limit ({code}): the next check tries again")
    elif status in (401, 403) or "AccessDenied" in code or "Unauthorized" in code:
        e = Skip(f"not allowed ({code}): the user is missing a policy on the card")
    else:
        e = Skip(f"AWS answered {status} ({code}{': ' + clean(why, 160) if why else ''})")
    e.code, e.why = code, clean(why, 300)
    return e


def _send(http, sign, method: str, service: str, region: str, host: str, path: str, body: bytes | None, headers: dict) -> tuple[int, bytes]:
    url = f"https://{host}{path}"
    if not re.match(r"^https://[a-z0-9.-]+\.amazonaws\.com/", url):
        raise providers.ServiceError("unexpected AWS link")
    try:
        return http(method, url, headers=sign(method, url, body, service, region, headers), body=body)
    except providers.ServiceError as e:
        if "size limit" in str(e):
            raise Skip("the answer was larger than the size limit") from None
        raise


def _json(http, sign, service: str, region: str, payload: dict | None, target: str = "", path: str = "/", method: str = "POST",
          version: str = "1.1") -> dict:
    """A JSON API: REST (Security Hub, GuardDuty) or with a target header (CloudTrail, Cost Explorer)."""
    headers = {}
    body = None
    if payload is not None:
        body = json.dumps(payload).encode()
        headers["Content-Type"] = f"application/x-amz-json-{version}" if target else "application/json"
    if target:
        headers["X-Amz-Target"] = target
    status, data = _send(http, sign, method, service, region, f"{service}.{region}.amazonaws.com", path, body, headers)
    try:
        doc = _d(json.loads(data or b"{}"))
    except ValueError:
        doc = {}
    if status == 200:
        return doc
    raise _fail(status, str(doc.get("__type") or doc.get("code") or doc.get("Code") or ""), str(doc.get("message") or doc.get("Message") or ""))


def _query(http, sign, service: str, region: str, host: str, params: dict) -> ET.Element:
    """A query API that answers in XML (STS, IAM, EC2)."""
    body = urllib.parse.urlencode(params).encode()
    status, data = _send(http, sign, "POST", service, region, host, "/", body,
                         {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8", "Accept": "text/xml"})
    try:
        root = _xml(data) if data else ET.Element("empty")
    except Skip:
        if status == 200:
            raise
        root = ET.Element("empty")      # an error that is not XML (a proxy, a gateway): the status still says why
    if status == 200:
        return root
    raise _fail(status, root.findtext(".//Code") or "", root.findtext(".//Message") or "")


# -- Account and basic protection --------------------------------------------------------------------------------------

def account(http, sign, home: str) -> tuple[str, str]:
    root = _query(http, sign, "sts", home, f"sts.{home}.amazonaws.com", {"Action": "GetCallerIdentity", "Version": "2011-06-15"})
    acct = clean(root.findtext(".//Account"), 20)
    if not re.fullmatch(r"\d{12}", acct):
        raise providers.ServiceError("AWS did not name the account: check the access key")
    return acct, clean(root.findtext(".//Arn"), 200)


def _iam(http, sign) -> dict:
    def ask(action: str) -> ET.Element:
        return _query(http, sign, "iam", GLOBAL, "iam.amazonaws.com", {"Action": action, "Version": "2010-05-08"})
    summary = {clean(e.findtext("key"), 60): int(_num(e.findtext("value"))) for e in ask("GetAccountSummary").iter("entry")}
    alias = clean(ask("ListAccountAliases").findtext(".//AccountAliases/member"), 80)
    try:
        ask("GetAccountPasswordPolicy")
        policy = True
    except Skip as e:
        if getattr(e, "code", "") != "NoSuchEntity":
            raise
        policy = False
    return {"alias": alias, "root_mfa": summary.get("AccountMFAEnabled") == 1, "root_keys": summary.get("AccountAccessKeysPresent", 0) > 0,
            "password_policy": policy}


def _trails(http, sign, home: str) -> bool:
    doc = _json(http, sign, "cloudtrail", home, {}, TRAIL + "DescribeTrails")
    return any(_d(t).get("IsMultiRegionTrail") is True for t in doc.get("trailList") or [])


# -- Security Hub ------------------------------------------------------------------------------------------------------

def _standard(sid: object) -> str:
    """standards/aws-foundational-security-best-practices/v/1.0.0 -> aws foundational security best practices 1.0.0"""
    parts = [p for p in str(sid or "").split("/") if p and p not in ("standards", "ruleset", "v")]
    return clean(" ".join(parts).replace("-", " "), 80)


def _hub_findings(http, sign, home: str, status: str, pages: int) -> tuple[list[dict], bool]:
    flt = {"RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}], "ComplianceStatus": [{"Value": status, "Comparison": "EQUALS"}]}
    if status == "FAILED":
        flt["WorkflowStatus"] = [{"Value": "NEW", "Comparison": "EQUALS"}, {"Value": "NOTIFIED", "Comparison": "EQUALS"}]
    out, nxt = [], None
    for _ in range(pages):
        doc = _json(http, sign, "securityhub", home, {"Filters": flt, "MaxResults": 100, **({"NextToken": nxt} if nxt else {})}, path="/findings")
        out += [f for f in doc.get("Findings") or [] if isinstance(f, dict)]
        nxt = doc.get("NextToken")
        if not nxt:
            return out, False
    return out, True


def _hub(http, sign, home: str) -> dict:
    try:
        failed, _ = _hub_findings(http, sign, home, "FAILED", 15)
        passed, cut = _hub_findings(http, sign, home, "PASSED", 15)
    except Skip as e:
        if getattr(e, "code", "") == "InvalidAccessException" or "not subscribed" in getattr(e, "why", ""):
            raise Unavailable(f"Security Hub is not switched on in {home}") from None
        raise
    recs: dict[str, dict] = {}
    bad_controls, good_controls, resources = set(), set(), set()
    standards: dict[str, dict] = {}

    def control(f: dict) -> tuple[str, list[str]]:
        c = _d(f.get("Compliance"))
        return (clean(c.get("SecurityControlId") or f.get("GeneratorId"), 120),
                [_standard(_d(s).get("StandardsId")) for s in c.get("AssociatedStandards") or []])

    for f in failed:
        cid, stds = control(f)
        bad_controls.add(cid)
        for s in stds:
            standards.setdefault(s, {"bad": set(), "good": set()})["bad"].add(cid)
        sev = SEV.get(str(_d(f.get("Severity")).get("Label")).lower(), "medium")
        title = clean(f.get("Title"), 200) or "Security Hub finding"
        ids = [clean(_d(x).get("Id"), 300) for x in f.get("Resources") or []] or [clean(f.get("Id"), 300)]
        resources.update(ids)
        r = recs.setdefault(title, {"name": title, "severity": sev, "resources": 0, "accounts": set()})
        r["resources"] += len(ids)
        r["accounts"].add(clean(f.get("AwsAccountId"), 20) or "account")
        if RANK[sev] > RANK[r["severity"]]:
            r["severity"] = sev
    for f in passed:
        cid, stds = control(f)
        good_controls.add(cid)
        for s in stds:
            standards.setdefault(s, {"bad": set(), "good": set()})["good"].add(cid)
    good = len(good_controls - bad_controls)
    total = good + len(bad_controls)
    return {
        "recs": sorted(({**r, "accounts": sorted(r["accounts"])} for r in recs.values()), key=lambda r: (-RANK[r["severity"]], -r["resources"], r["name"])),
        "score": ({"percent": round(100 * good / total, 1), "current": good, "max": total, "label": "Approximate" if cut else None} if total else None),
        "policy": {"resources": len(resources), "policies": len(bad_controls), "assignments": None,
                   "standards": sorted(({"name": n, "state": "Failed" if s["bad"] else "Passed", "passed": len(s["good"] - s["bad"]), "failed": len(s["bad"]), "account": home}
                                        for n, s in standards.items() if n), key=lambda s: s["name"])[:30]},
    }


# -- GuardDuty ---------------------------------------------------------------------------------------------------------

def _severity(n: float) -> str:
    return "critical" if n >= 9 else "high" if n >= 7 else "medium" if n >= 4 else "low"


def _guardduty(http, sign, region: str) -> tuple[bool, list[dict]]:
    """(switched on, active findings) of one region."""
    ids = [str(i) for i in _json(http, sign, "guardduty", region, None, path="/detector", method="GET").get("detectorIds") or []
           if re.fullmatch(r"[0-9a-f]{32}", str(i))]
    if not ids:
        return False, []
    base = f"/detector/{ids[0]}/findings"
    found = _json(http, sign, "guardduty", region, {"findingCriteria": {"criterion": {"service.archived": {"equals": ["false"]}}}, "maxResults": 50,
                                                    "sortCriteria": {"attributeName": "severity", "orderBy": "DESC"}}, path=base).get("findingIds") or []
    if not found:
        return True, []
    out = []
    for f in _json(http, sign, "guardduty", region, {"findingIds": [str(i) for i in found[:50]]}, path=base + "/get").get("findings") or []:
        f = _d(f)
        res = _d(f.get("resource"))
        what = (_d(res.get("instanceDetails")).get("instanceId") or _d(res.get("accessKeyDetails")).get("userName")
                or _d(res.get("s3BucketDetails")).get("name") or res.get("resourceType"))
        out.append({"id": clean(f.get("id"), 120), "title": clean(f.get("title"), 200) or "GuardDuty finding", "severity": _severity(_num(f.get("severity"))),
                    "status": "active", "time": clean(f.get("updatedAt") or f.get("createdAt"), 40), "resource": clean(what, 160) or None,
                    "account": region, "url": f"https://{region}.console.aws.amazon.com/guardduty/home?region={region}#/findings",
                    "description": clean(f.get("description"), 400) or None, "tactic": clean(f.get("type"), 80) or None})
    return True, out


# -- Network -----------------------------------------------------------------------------------------------------------

def _ec2(http, sign, region: str, action: str) -> list[ET.Element]:
    roots, nxt = [], None
    for _ in range(5):
        root = _query(http, sign, "ec2", region, f"ec2.{region}.amazonaws.com",
                      {"Action": action, "Version": "2016-11-15", "MaxResults": "1000", **({"NextToken": nxt} if nxt else {})})
        roots.append(root)
        nxt = root.findtext("nextToken")
        if not nxt:
            break
    return roots


def _network(http, sign, region: str) -> dict:
    opened: dict[str, dict[int, str]] = {}
    names: dict[str, str] = {}
    for root in _ec2(http, sign, region, "DescribeSecurityGroups"):
        for g in root.findall("securityGroupInfo/item"):
            gid = clean(g.findtext("groupId"), 40)
            names[gid] = clean(g.findtext("groupName"), 80) or gid
            ports: dict[int, str] = {}
            for p in g.findall("ipPermissions/item"):
                proto = (p.findtext("ipProtocol") or "").lower()
                anyone = any((c.text or "").strip() == "0.0.0.0/0" for c in p.iter("cidrIp")) or any((c.text or "").strip() == "::/0" for c in p.iter("cidrIpv6"))
                if not anyone or proto not in ("tcp", "6", "-1"):
                    continue
                lo, hi = (0, 65535) if proto == "-1" else (int(_num(p.findtext("fromPort"))), int(_num(p.findtext("toPort"))))
                label = "all traffic" if proto == "-1" else f"tcp {lo}" if lo == hi else f"tcp {lo}-{hi}"
                for port in PORTS:
                    if lo <= port <= hi:
                        ports.setdefault(port, label)
            opened[gid] = ports
    exposed, public, used = [], 0, Counter()
    for root in _ec2(http, sign, region, "DescribeInstances"):
        for i in root.findall("reservationSet/item/instancesSet/item"):
            groups = [clean(x.findtext("groupId"), 40) for x in i.findall("groupSet/item")]
            used.update(groups)
            ip = clean(i.findtext("ipAddress"), 45)
            if not ip or (i.findtext("instanceState/name") or "") in ("terminated", "shutting-down"):
                continue
            public += 1
            ports = {p for g in groups for p in opened.get(g, {})}        # security groups only allow: any one group is enough
            if ports:
                name = next((x.findtext("value") for x in i.findall("tagSet/item") if x.findtext("key") == "Name"), None)
                exposed.append({"vm": clean(name or i.findtext("instanceId"), 80), "ip": ip, "ports": labels(ports), "account": region})
    rules = []
    for gid, ports in opened.items():
        by_rule: dict[str, list[int]] = {}
        for port, rule in ports.items():
            by_rule.setdefault(rule, []).append(port)
        rules += [{"nsg": names[gid], "rule": rule, "ports": labels(p), "account": region, "attached": used[gid]} for rule, p in by_rule.items()]
    return {"exposed": exposed, "rules": rules, "nsgs": len(opened), "public": public}


# -- CloudTrail: changes and console sign-ins --------------------------------------------------------------------------

def _trail_events(http, sign, region: str, now: datetime, key: str, value: str, pages: int) -> list[dict]:
    out, nxt = [], None
    start = int((now - timedelta(hours=ACTIVITY_HOURS)).timestamp())
    for _ in range(pages):
        doc = _json(http, sign, "cloudtrail", region, {"StartTime": start, "EndTime": int(now.timestamp()), "MaxResults": 50,
                                                      "LookupAttributes": [{"AttributeKey": key, "AttributeValue": value}],
                                                      **({"NextToken": nxt} if nxt else {})}, TRAIL + "LookupEvents")
        out += [e for e in doc.get("Events") or [] if isinstance(e, dict)]
        nxt = doc.get("NextToken")
        if not nxt:
            break
        time.sleep(0.6)       # CloudTrail allows two lookups a second
    return out


def _trail(http, sign, home: str, now: datetime) -> tuple[list[dict], dict]:
    """(security-relevant changes, console sign-in attacks) of the last 48 hours."""
    raw: dict[str, dict] = {}
    for region in dict.fromkeys([home, GLOBAL]):
        for key, value, pages in (("ReadOnly", "false", 6), ("EventName", "ConsoleLogin", 3)):
            for e in _trail_events(http, sign, region, now, key, value, pages):
                raw.setdefault(str(e.get("EventId")), {**e, "_region": region})
    out, logins, denied = [], [], Counter()
    for e in raw.values():
        try:
            detail = _d(json.loads(e.get("CloudTrailEvent") or "{}"))
        except ValueError:
            detail = {}
        ident = _d(detail.get("userIdentity"))
        user = clean(e.get("Username") or ident.get("userName") or str(ident.get("arn") or "").rsplit("/", 1)[-1] or ident.get("type"), 120) or "unknown"
        ip = clean(detail.get("sourceIPAddress"), 45)
        when = datetime.fromtimestamp(_num(e.get("EventTime")), UTC).isoformat() if e.get("EventTime") else now.isoformat()
        name, err = str(e.get("EventName") or ""), str(detail.get("errorCode") or "")
        row = {"time": when, "caller": user, "ip": ip or None, "account": e["_region"],
               "resource": clean(next((_d(r).get("ResourceName") for r in e.get("Resources") or [] if _d(r).get("ResourceName")), ""), 80) or None}
        if name == "ConsoleLogin":
            result = str(_d(detail.get("responseElements")).get("ConsoleLogin") or "")
            if result == "Failure":
                logins.append({"user": user.lower(), "ip": ip, "country": "", "time": when, "locked": False, "stage": "guess"})
            elif result == "Success" and ident.get("type") == "Root":
                out.append({**row, "what": "The root user signed in to the console", "severity": "high"})
            elif result == "Success" and _d(detail.get("additionalEventData")).get("MFAUsed") == "No" and ident.get("type") == "IAMUser":
                out.append({**row, "what": "Console sign-in without MFA", "severity": "medium"})
        elif err in DENIED:
            denied[user] += 1
        elif name in WATCH and not err:
            out.append({**row, "what": WATCH[name][0], "severity": WATCH[name][1]})
    out += [{"time": now.isoformat(), "what": f"{n} operations refused for lack of permission", "severity": "medium", "caller": who,
             "ip": None, "resource": None, "account": home} for who, n in denied.items() if n >= DENIED_MANY]
    attacks, users = attacks_from(logins)
    return (sorted(sorted(out, key=lambda x: x["time"], reverse=True), key=lambda x: -RANK[x["severity"]])[:100],
            {"available": True, "why": None, "failed": len(logins), "users": users, "attacks": attacks})


# -- Cost and savings --------------------------------------------------------------------------------------------------

def _cost(http, sign, now: datetime) -> dict:
    this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    prev = (this - timedelta(days=1)).replace(day=1)
    body = {"TimePeriod": {"Start": prev.strftime("%Y-%m-%d"), "End": (now + timedelta(days=1)).strftime("%Y-%m-%d")}, "Granularity": "DAILY",
            "Metrics": ["UnblendedCost"], "GroupBy": [{"Type": "DIMENSION", "Key": "SERVICE"}]}
    by: Counter = Counter()
    days: Counter = Counter()
    last, currency, nxt = 0.0, None, None
    for _ in range(3):
        try:
            doc = _json(http, sign, "ce", GLOBAL, {**body, **({"NextPageToken": nxt} if nxt else {})}, "AWSInsightsIndexService.GetCostAndUsage")
        except Skip as e:
            if getattr(e, "code", "") == "DataUnavailableException" or "not enabled for cost explorer" in getattr(e, "why", "").lower():
                raise Unavailable("Cost Explorer is not switched on in this account (Billing and Cost Management, Cost Explorer, Launch; data follows within a day)") from None
            raise
        for r in doc.get("ResultsByTime") or []:
            day = str(_d(_d(r).get("TimePeriod")).get("Start") or "")[:10]
            if not re.fullmatch(r"\d{4}-\d\d-\d\d", day):
                continue
            days[day] += 0.0
            for g in _d(r).get("Groups") or []:
                m = _d(_d(_d(g).get("Metrics")).get("UnblendedCost"))
                amount = _num(m.get("Amount"))
                currency = currency or clean(m.get("Unit"), 3).upper() or None
                days[day] += amount
                if day[:7] == this.strftime("%Y-%m"):
                    by[clean(next(iter(_d(g).get("Keys") or []), ""), 80) or "Other"] += amount
                else:
                    last += amount
        nxt = doc.get("NextPageToken")
        if not nxt:
            break
    return {"currency": currency, "month_to_date": round(sum(by.values()), 2), "last_month": round(last, 2),
            "by_service": [{"name": n, "amount": round(v, 2)} for n, v in by.most_common(12) if v >= 0.005],
            "daily": [{"d": d, "amount": round(v, 2)} for d, v in sorted(days.items())][-62:]}


def _savings(http, sign) -> list[dict]:
    try:
        doc = _json(http, sign, "cost-optimization-hub", GLOBAL, {"maxResults": 100, "orderBy": {"dimension": "EstimatedMonthlySavings", "order": "Desc"}},
                    "CostOptimizationHubService.ListRecommendations", version="1.0")
    except Skip as e:
        why = getattr(e, "why", "").lower()
        if "enroll" in why or "opt" in why or getattr(e, "code", "") == "ValidationException":
            raise Unavailable("Cost Optimization Hub is not switched on (Billing and Cost Management, Cost Optimization Hub, Enroll; it is free)") from None
        raise
    out = []
    for x in doc.get("items") or []:
        x = _d(x)
        kind = clean(x.get("currentResourceType"), 40)
        now_, then = clean(x.get("currentResourceSummary"), 60), clean(x.get("recommendedResourceSummary"), 60)
        out.append({"title": ACTIONS.get(str(x.get("actionType")), clean(x.get("actionType"), 40) or "Recommendation") + (f" ({kind})" if kind else ""),
                    "impact": None, "resource": clean(str(x.get("resourceId") or "").rsplit("/", 1)[-1], 120) or None,
                    "detail": ", ".join(p for p in (f"{now_} to {then}" if now_ and then and now_ != then else now_, clean(x.get("region"), 20)) if p) or None,
                    "account": clean(x.get("accountId"), 20) or None, "saving": round(_num(x.get("estimatedMonthlySavings")), 2) or None,
                    "currency": clean(x.get("currencyCode"), 3).upper() or None, "period": "month"})
    return sorted(out, key=lambda a: -(a["saving"] or 0))[:30]


# -- One account -------------------------------------------------------------------------------------------------------

def collect(creds: dict, st: dict, http=None, now: datetime | None = None) -> dict:
    http = http or providers.http
    now = now or datetime.now(UTC)
    home, every = regions(st)
    if not REGION.match(home) or len(every) > MAX_REGIONS or not all(REGION.match(r) for r in every):
        raise providers.ServiceError(f"enter the home region, for example me-central-1, and at most {MAX_REGIONS - 1} further regions")
    sign = signer(creds, st)
    acct, _ = account(http, sign, home)          # also proves the key works: a failure here stops the check
    missing: list[str] = []
    unavailable: dict[str, str] = {}
    ok: set[str] = set()

    def part(key: str, label: str, fn, *args):
        try:
            value = fn(http, sign, *args)
        except Unavailable as e:
            unavailable.setdefault(key, str(e))
            return None
        except Skip as e:
            missing.append(f"{label}: {e}")
            return None
        ok.add(key)
        return value

    def out(key: str, value, empty=None):
        """The part's value; empty (not None) when the account does not offer it, so no old value is shown for it."""
        return value if key in ok else empty if key in unavailable else None

    iam = part("iam", "IAM account summary", _iam)
    multi = part("trails", "CloudTrail trails", _trails, home)
    hub = part("recommendations", "Security Hub", _hub, home)
    if "recommendations" in unavailable:        # the score and the standards come from Security Hub too
        unavailable["score"] = unavailable["standards"] = unavailable["recommendations"]
    plans, alerts = [], []
    net = {"exposed": [], "rules": [], "nsgs": 0, "public": 0}
    for r in every:
        duty = part("alerts", f"GuardDuty ({r})", _guardduty, r)
        if duty:
            plans.append({"account": r, "name": "GuardDuty", "on": duty[0], "tier": r})
            alerts += duty[1]
        n = part("network", f"security groups ({r})", _network, r)
        if n:
            for k in ("exposed", "rules"):
                net[k] += n[k]
            net["nsgs"], net["public"] = net["nsgs"] + n["nsgs"], net["public"] + n["public"]
    if hub or "recommendations" in unavailable:
        plans.append({"account": home, "name": "Security Hub", "on": bool(hub), "tier": home})
    if iam:
        plans += [{"account": "account", "name": "Root user MFA", "on": iam["root_mfa"], "tier": "IAM"},
                  {"account": "account", "name": "No root access keys", "on": not iam["root_keys"], "tier": "IAM"},
                  {"account": "account", "name": "Password policy", "on": iam["password_policy"], "tier": "IAM"}]
    if multi is not None:
        plans.append({"account": "account", "name": "CloudTrail in all regions", "on": multi, "tier": "CloudTrail"})
    trail = part("activity", "CloudTrail events", _trail, home, now)
    if str(st.get("read_cost", 1)) in ("0", "False"):
        unavailable["cost"] = "reading cost is switched off on the card (AWS charges 0.01 USD per request)"
        cost = None
    else:
        cost = part("cost", "cost", _cost, now)
    savings = part("savings", "Cost Optimization Hub", _savings)
    recs = hub["recs"] if hub else []
    return {
        "accounts": [{"id": acct, "name": (iam or {}).get("alias") or acct, "state": "Enabled"}],
        "score": hub["score"] if hub else None,
        "controls": [],
        "recommendations": out("recommendations", recs[:60], []),
        "rec_counts": dict(Counter(r["severity"] for r in recs)),
        "plans": plans or None,
        "alerts": out("alerts", sorted(sorted(alerts, key=lambda a: a["time"], reverse=True), key=lambda a: -RANK[a["severity"]])[:50]),
        "cost": out("cost", cost),
        "savings": out("savings", savings, []),
        "advisor_counts": {"Cost": len(savings or [])},
        "network": out("network", {**net, "exposed": net["exposed"][:100], "rules": sorted(net["rules"], key=lambda r: -r["attached"])[:100]}),
        "policy": hub["policy"] if hub else out("recommendations", None, {"resources": 0, "policies": 0, "assignments": None, "standards": []}),
        "activity": trail[0] if trail else None,
        "signins": trail[1] if trail else None,
        "unavailable": unavailable,
        "missing": missing[:40],
    }


def test(creds: dict, st: dict) -> str:
    home, every = regions(st)
    if not REGION.match(home):
        raise providers.ServiceError("enter the home region, for example me-central-1")
    acct, arn = account(providers.http, signer(creds, st), home)
    return f"Signed in to AWS read-only: account {acct} as {arn.rsplit('/', 1)[-1]} ({', '.join(every)})"
