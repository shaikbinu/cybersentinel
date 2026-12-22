# ruff: noqa: E501  (API paths and messages)
"""Oracle Cloud Infrastructure (OCI), read-only through its REST APIs. See cloud.py for what is kept.

Identity: an API signing key of a user that belongs to a read-only group. Every request is signed with the private
key (RSA-SHA256 over the request line, host and date; for POST also the body hash), as OCI requires. The key is kept
in OpenBao only. Policy for the group, all read-only, in the root compartment:

    Allow group <group> to inspect tenancies in tenancy
    Allow group <group> to read cloud-guard-family in tenancy
    Allow group <group> to read usage-report in tenancy
    Allow group <group> to read optimizer-api-family in tenancy

Read: the tenancy name, Cloud Guard status, security score and active problems (threat and activity problems are
shown as alerts, configuration problems as recommendations), cost by service for this and last month (Usage API) and
Cloud Advisor recommendations. Each part is independent: a missing policy skips that part only.

The requests that only read but use POST (security score, usage summary) are part of the read-only API: nothing is
created or changed.
"""

import base64
import email.utils
import hashlib
import json
import re
import urllib.parse
from collections import Counter
from datetime import UTC, datetime, timedelta

from . import providers
from .cloud import Skip
from .feeds import clean

OCID = re.compile(r"^ocid1\.(tenancy|user)\.[a-z0-9-]*\.[a-z0-9-]*\.[a-z0-9]{20,120}$")
FINGERPRINT = re.compile(r"^([0-9a-f]{2}:){15}[0-9a-f]{2}$")
REGION = re.compile(r"^[a-z]{2,3}-[a-z]{3,20}-[1-9]$")
_PEM = re.compile(r"-----BEGIN ((?:RSA )?PRIVATE KEY)-----(.*?)-----END \1-----", re.S)
SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "minor": "low"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
ALERT_DETECTORS = ("IAAS_THREAT_DETECTOR", "IAAS_ACTIVITY_DETECTOR", "IAAS_INSTANCE_SECURITY_DETECTOR")
MAX_PAGES = 10


def pem(value: str) -> str:
    """The private key as PEM text. A key pasted into a one-line field loses its line breaks: they are rebuilt.
    Raises ValueError when it is not an unencrypted RSA private key in PEM form."""
    text = str(value or "")
    if "ENCRYPTED" in text:
        raise ValueError("the private key is protected with a passphrase: use an API key without one")
    m = _PEM.search(text)
    if not m:
        raise ValueError("paste the whole private key file, from its BEGIN PRIVATE KEY line to its END PRIVATE KEY line")
    body = re.sub(r"\s+", "", m.group(2))
    if not re.fullmatch(r"[A-Za-z0-9+/=]{300,6000}", body):
        raise ValueError("the private key is not valid PEM text")
    lines = "\n".join(body[i:i + 64] for i in range(0, len(body), 64))
    return f"-----BEGIN {m.group(1)}-----\n{lines}\n-----END {m.group(1)}-----\n"


def load_key(value: str):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    try:
        key = serialization.load_pem_private_key(pem(value).encode(), password=None)
    except (ValueError, TypeError) as e:
        raise providers.ServiceError(f"the private key could not be read: {clean(str(e), 160)}") from None
    if not isinstance(key, rsa.RSAPrivateKey):
        raise providers.ServiceError("the private key is not an RSA key (OCI API keys are RSA)")
    return key


def regions(st: dict) -> tuple[str, str]:
    """(home region, Cloud Guard reporting region)."""
    home = str(st.get("region") or "").strip().lower()
    return home, (str(st.get("cloudguard_region") or "").strip().lower() or home)


def hosts(st: dict) -> tuple[str, ...]:
    """The four API hosts of the configured region(s), for the egress approval."""
    home, guard = regions(st)
    if not REGION.match(home) or not REGION.match(guard):
        return ()
    return (f"identity.{home}.oci.oraclecloud.com", f"cloudguard-cp-api.{guard}.oci.oraclecloud.com",
            f"usageapi.{home}.oci.oraclecloud.com", f"optimizer.{home}.oci.oraclecloud.com")


def signer(creds: dict, st: dict):
    """A function (method, url, body) -> request headers carrying the OCI signature."""
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    tenancy, user = str(st.get("tenancy") or "").strip(), str(st.get("user") or "").strip()
    fp = str(st.get("fingerprint") or "").strip().lower()
    if not (OCID.match(tenancy) and OCID.match(user) and FINGERPRINT.match(fp) and creds.get("private_key")):
        raise providers.ServiceError("enter the tenancy OCID, the user OCID, the key fingerprint and the private key")
    key = load_key(creds["private_key"])
    key_id = f"{tenancy}/{user}/{fp}"

    def sign(method: str, url: str, body: bytes | None = None, now: datetime | None = None) -> dict:
        u = urllib.parse.urlsplit(url)
        date = email.utils.format_datetime(now or datetime.now(UTC), usegmt=True)
        names = ["(request-target)", "host", "date"]
        lines = [f"(request-target): {method.lower()} {u.path}{'?' + u.query if u.query else ''}", f"host: {u.netloc}",
                 f"date: {date}"]
        headers = {"Date": date}
        if body is not None:
            digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
            names += ["x-content-sha256", "content-type", "content-length"]
            lines += [f"x-content-sha256: {digest}", "content-type: application/json", f"content-length: {len(body)}"]
            headers.update({"x-content-sha256": digest, "Content-Type": "application/json"})
        sig = base64.b64encode(key.sign("\n".join(lines).encode(), padding.PKCS1v15(), hashes.SHA256())).decode()
        headers["Authorization"] = (f'Signature version="1",keyId="{key_id}",algorithm="rsa-sha256",'
                                    f'headers="{" ".join(names)}",signature="{sig}"')
        return headers
    return sign


def _call(http, sign, method: str, url: str, body: bytes | None = None) -> tuple[object, dict]:
    if not re.match(r"^https://[a-z0-9.-]+\.oci\.oraclecloud\.com/", url):
        raise providers.ServiceError("unexpected Oracle Cloud link")
    status, data, hdrs = http(method, url, headers=sign(method, url, body), body=body)
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        doc = {}
    if status == 200:
        return doc, hdrs or {}
    code = clean(doc.get("code") if isinstance(doc, dict) else "", 60) or str(status)
    if status == 401:
        raise Skip(f"Oracle Cloud refused the signature ({code}): check the user OCID, the fingerprint, the private "
                   "key and that this server's clock is right")
    if status in (403, 404):
        raise Skip(f"not allowed or not found ({code}): the user's group is missing a policy on the card")
    if status == 429:
        raise Skip("Oracle Cloud rate limit (429): the next check tries again")
    raise Skip(f"Oracle Cloud answered {status} ({code})")


def _items(doc) -> list[dict]:
    rows = doc.get("items") if isinstance(doc, dict) else doc
    return [x for x in rows or [] if isinstance(x, dict)] if isinstance(rows, list) else []


def _pages(http, sign, url: str) -> list[dict]:
    out, page = [], None
    for _ in range(MAX_PAGES):
        doc, hdrs = _call(http, sign, "GET", url + (f"&page={urllib.parse.quote(page, safe='')}" if page else ""))
        out += _items(doc)
        page = hdrs.get("opc-next-page")
        if not page:
            break
    return out


def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _title(rule: object) -> str:
    """BUCKET_IS_PUBLIC -> Bucket is public."""
    text = clean(str(rule or "").replace("_", " ").lower(), 160)
    return text[:1].upper() + text[1:] if text else "Cloud Guard problem"


def tenancy_name(http, sign, st: dict) -> str:
    home, _ = regions(st)
    doc, _ = _call(http, sign, "GET", f"https://identity.{home}.oci.oraclecloud.com/20160918/tenancies/"
                                      f"{urllib.parse.quote(str(st['tenancy']), safe='')}")
    return clean(doc.get("name") if isinstance(doc, dict) else "", 80) or "tenancy"


def _guard_status(http, sign, guard: str, q: str) -> tuple[bool, str | None]:
    doc, _ = _call(http, sign, "GET", f"https://cloudguard-cp-api.{guard}.oci.oraclecloud.com/20200131/configuration?{q}")
    doc = doc if isinstance(doc, dict) else {}
    return str(doc.get("status")).upper() == "ENABLED", clean(doc.get("reportingRegion"), 30) or None


def _score(http, sign, guard: str, q: str) -> dict | None:
    doc, _ = _call(http, sign, "POST", f"https://cloudguard-cp-api.{guard}.oci.oraclecloud.com/20200131/securityScores?{q}", b"")
    row = next((x for x in _items(doc) if x.get("securityScore") is not None), None)
    if row is None:
        return None
    return {"percent": round(_num(row.get("securityScore")), 1), "current": None, "max": None,
            "label": clean(row.get("securityRating"), 20).capitalize() or None}


def _problems(http, sign, guard: str, q: str) -> list[dict]:
    return _pages(http, sign, f"https://cloudguard-cp-api.{guard}.oci.oraclecloud.com/20200131/problems?{q}"
                              "&compartmentIdInSubtree=true&accessLevel=ACCESSIBLE&lifecycleState=ACTIVE&limit=100")


def _cost(http, sign, home: str, tenancy: str, now: datetime) -> dict:
    this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    prev = (this - timedelta(days=1)).replace(day=1)
    end = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    body = json.dumps({"tenantId": tenancy, "timeUsageStarted": prev.strftime(fmt), "timeUsageEnded": end.strftime(fmt),
                       "granularity": "DAILY", "queryType": "COST", "groupBy": ["service"]}).encode()
    doc, _ = _call(http, sign, "POST", f"https://usageapi.{home}.oci.oraclecloud.com/20200107/usage", body)
    by: Counter = Counter()
    days: Counter = Counter()
    last, currency = 0.0, None
    for x in _items(doc):
        amount = _num(x.get("computedAmount"))
        currency = currency or clean(x.get("currency"), 3).upper() or None
        if re.fullmatch(r"\d{4}-\d\d-\d\d", str(x.get("timeUsageStarted") or "")[:10]):
            days[str(x["timeUsageStarted"])[:10]] += amount
        if str(x.get("timeUsageStarted") or "")[:7] == this.strftime("%Y-%m"):
            by[clean(x.get("service"), 80) or "Other"] += amount
        else:
            last += amount
    return {"currency": currency, "month_to_date": round(sum(by.values()), 2), "last_month": round(last, 2),
            "by_service": [{"name": n, "amount": round(v, 2)} for n, v in by.most_common(12) if v > 0],
            "daily": [{"d": d, "amount": round(v, 2)} for d, v in sorted(days.items())][-62:]}


def _savings(http, sign, home: str, q: str) -> list[dict]:
    out = []
    for x in _pages(http, sign, f"https://optimizer.{home}.oci.oraclecloud.com/20200606/recommendations?{q}"
                                "&compartmentIdInSubtree=true&limit=100"):
        if str(x.get("status") or "PENDING").upper() != "PENDING" or str(x.get("lifecycleState") or "ACTIVE").upper() != "ACTIVE":
            continue
        n = sum(int(_num(c.get("count"))) for c in x.get("resourceCounts") or []
                if isinstance(c, dict) and str(c.get("status")).upper() == "PENDING")
        out.append({"title": clean(x.get("name"), 200) or "Recommendation", "impact": clean(x.get("importance"), 10).lower() or None,
                    "resource": f"{n} resource(s)" if n else None, "detail": None, "account": None,
                    "saving": _num(x.get("estimatedCostSaving")) or None, "currency": None, "period": "month"})
    return sorted(out, key=lambda a: -(a["saving"] or 0))[:30]


def collect(creds: dict, st: dict, http=None, now: datetime | None = None) -> dict:
    http = http or providers.http_with_headers
    now = now or datetime.now(UTC)
    home, guard = regions(st)
    if not REGION.match(home) or not REGION.match(guard):
        raise providers.ServiceError("enter the home region, for example me-dubai-1")
    sign = signer(creds, st)
    tenancy = str(st["tenancy"]).strip()
    q = urllib.parse.urlencode({"compartmentId": tenancy})
    name = tenancy_name(http, sign, st)          # also proves the key works: a failure here stops the check
    missing: list[str] = []

    def part(label: str, fn, *args):
        try:
            return True, fn(http, sign, *args)
        except Skip as e:
            missing.append(f"{label}: {e}")
            return False, None

    ok_status, status = part("Cloud Guard status", _guard_status, guard, q)
    enabled, reporting = status if ok_status else (None, None)
    if reporting and reporting != guard:
        missing.append(f"Cloud Guard reports in {reporting}: set that as the Cloud Guard reporting region on the card")
    ok_score, score = part("security score", _score, guard, q)
    ok_probs, problems = part("Cloud Guard problems", _problems, guard, q)
    ok_cost, cost = part("cost", _cost, home, tenancy, now)
    ok_sav, savings = part("Cloud Advisor", _savings, home, q)

    alerts, recs = [], {}
    for p in problems or []:
        sev = SEV.get(str(p.get("riskLevel")).lower(), "medium")
        title = _title(p.get("detectorRuleId"))
        if str(p.get("detectorId") or "").upper() in ALERT_DETECTORS:
            alerts.append({"id": clean(p.get("id"), 160), "title": title, "severity": sev, "status": "active",
                           "time": clean(p.get("timeLastDetected") or p.get("timeFirstDetected"), 40) or now.isoformat(),
                           "resource": clean(p.get("resourceName"), 160) or None, "account": clean(p.get("region"), 30) or name,
                           "url": None, "description": clean(", ".join(str(x) for x in p.get("labels") or []), 200) or None,
                           "tactic": None})
        else:
            r = recs.setdefault(title, {"name": title, "severity": sev, "resources": 0, "accounts": set()})
            r["resources"] += 1
            r["accounts"].add(clean(p.get("resourceType"), 40) or "resource")
            if RANK[sev] > RANK[r["severity"]]:
                r["severity"] = sev
    rec_rows = sorted(({**r, "accounts": sorted(r["accounts"])} for r in recs.values()),
                      key=lambda r: (-RANK[r["severity"]], -r["resources"], r["name"]))
    return {
        "accounts": [{"id": tenancy, "name": name, "state": "Cloud Guard on" if enabled else "Cloud Guard off"
                      if enabled is False else home}],
        "score": score if ok_score else None,
        "controls": [],
        "recommendations": rec_rows[:60] if ok_probs else None,
        "rec_counts": dict(Counter(r["severity"] for r in rec_rows)),
        "plans": ([{"account": name, "name": "Cloud Guard", "on": bool(enabled), "tier": reporting or guard}]
                  if ok_status else None),
        "alerts": (sorted(sorted(alerts, key=lambda a: a["time"], reverse=True), key=lambda a: -RANK[a["severity"]])[:50]
                   if ok_probs else None),
        "cost": cost if ok_cost else None,
        "savings": savings if ok_sav else None,
        "advisor_counts": {"Cost": len(savings or [])},
        "missing": missing[:40],
    }


def test(creds: dict, st: dict) -> str:
    home, _ = regions(st)
    if not REGION.match(home):
        raise providers.ServiceError("enter the home region, for example me-dubai-1")
    name = tenancy_name(providers.http_with_headers, signer(creds, st), st)
    return f"Signed in to Oracle Cloud read-only: tenancy {name} ({home})"
