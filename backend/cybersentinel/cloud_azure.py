# ruff: noqa: E501  (API paths and messages)
"""Microsoft Azure, read-only through Azure Resource Manager (management.azure.com). See cloud.py for what is kept.

Identity: an Entra ID app registration (client credentials). The app registered for Microsoft 365 can be reused with
a second client secret. It needs three built-in roles on each subscription (or on a management group above them),
all read-only: Reader, Security Reader and Cost Management Reader.

Per subscription: Defender for Cloud secure score and controls, unhealthy assessments (recommendations), Defender
plans (pricings), active security alerts of the last 30 days, month-to-date and last month's cost by service, and
Azure Advisor recommendations. Each part is independent: a missing role or a rate limit skips that part only.
"""

import json
import re
import urllib.parse
from collections import Counter
from datetime import UTC, datetime, timedelta

from . import providers
from .cloud import Skip, Unavailable
from .feeds import clean

ARM ="https://management.azure.com"
LOGIN = "https://login.microsoftonline.com"
SCOPE = "https://management.azure.com/.default"
HOSTS = ("login.microsoftonline.com", "management.azure.com", "graph.microsoft.com")   # Graph: sign-in attacks (optional)
GUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
MAX_SUBS = 25
ALERT_DAYS = 30
SEV = {"critical": "critical", "high": "high", "medium": "medium", "low": "low", "informational": "low"}
RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}
PLAN_NAMES = {
    "VirtualMachines": "Servers", "SqlServers": "Azure SQL", "SqlServerVirtualMachines": "SQL on machines",
    "AppServices": "App Service", "StorageAccounts": "Storage", "KeyVaults": "Key Vault", "Arm": "Resource Manager",
    "Dns": "DNS", "OpenSourceRelationalDatabases": "Open-source databases", "CosmosDbs": "Cosmos DB",
    "Containers": "Containers", "CloudPosture": "Defender CSPM", "Api": "APIs", "AI": "AI services",
    "Discovery": "Resource discovery (free)", "FoundationalCspm": "Foundational CSPM (free)",
}
TERMS = {"P1Y": "1-year term", "P3Y": "3-year term", "P5Y": "5-year term"}


def _d(v) -> dict:
    return v if isinstance(v, dict) else {}


def _doc(data: bytes) -> dict:
    try:
        return _d(json.loads(data or b"{}"))
    except ValueError:
        return {}


def _num(v) -> float:
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def _when(v) -> datetime | None:
    try:      # Azure sends seven fractional digits: keep six
        dt = datetime.fromisoformat(re.sub(r"(\.\d{6})\d+", r"\1", str(v)).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def token(creds: dict, st: dict, http, scope: str = SCOPE) -> str:
    tenant, client = str(st.get("tenant_id") or "").lower(), str(st.get("client_id") or "").lower()
    secret = creds.get("client_secret") or ""
    if not (GUID.match(tenant) and GUID.match(client) and secret):
        raise providers.ServiceError("enter the tenant ID, the application (client) ID and the client secret")
    body = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": client, "client_secret": secret,
                                   "scope": scope}).encode()
    status, data = http("POST", f"{LOGIN}/{tenant}/oauth2/v2.0/token",
                        headers={"Content-Type": "application/x-www-form-urlencoded"}, body=body)
    doc = _doc(data)
    if status != 200 or not doc.get("access_token"):
        raise providers.ServiceError(f"Entra ID refused the app sign-in ({clean(doc.get('error') or status, 60)}): check "
                                     "the tenant ID, client ID and that the client secret has not expired")
    return str(doc["access_token"])


def _call(http, tok: str, method: str, url: str, body: bytes | None = None) -> dict:
    if not url.startswith(ARM + "/"):
        raise providers.ServiceError("unexpected Azure link")
    headers = {"Authorization": f"Bearer {tok}"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    try:
        status, data = http(method, url, headers=headers, body=body)
    except providers.ServiceError as e:
        if "size limit" in str(e):          # one oversized list skips its own part, not the whole check
            raise Skip("the answer was larger than the size limit") from None
        raise
    doc = _doc(data)
    if status == 200:
        return doc
    code = clean(_d(doc.get("error")).get("code"), 60) or str(status)
    if status in (401, 403):
        raise Skip(f"not allowed ({code}): the app is missing a role here")
    if status == 429:
        raise Skip("Azure rate limit (429): the next check tries again")
    why = clean(_d(doc.get("error")).get("message"), 160)
    raise Skip(f"Azure answered {status} ({code}{': ' + why if why else ''})")


def _list(http, tok: str, path: str, version: str, extra: str = "", pages: int = 10) -> list[dict]:
    url, out = f"{ARM}{path}?api-version={version}{extra}", []
    for _ in range(pages):
        doc = _call(http, tok, "GET", url)
        out += [x for x in doc.get("value") or [] if isinstance(x, dict)]
        url = doc.get("nextLink")
        if not url:
            break
    return out


def wanted(st: dict) -> set[str]:
    """Subscription IDs named on the card (empty: every subscription the app can see)."""
    return {p.strip().lower() for p in str(st.get("subscriptions") or "").split(",") if p.strip()}


def subscriptions(http, tok: str, st: dict) -> list[dict]:
    out = []
    for s in _list(http, tok, "/subscriptions", "2022-12-01"):
        sid = str(s.get("subscriptionId") or "").lower()
        if GUID.match(sid):
            out.append({"id": sid, "name": clean(s.get("displayName"), 80) or sid, "state": clean(s.get("state"), 20)})
    want = wanted(st)
    return [s for s in out if s["id"] in want] if want else out


# -- One subscription ---------------------------------------------------------------------------------------------------

def _score(http, tok: str, base: str) -> tuple[float, float]:
    rows = _list(http, tok, f"{base}/Microsoft.Security/secureScores", "2020-01-01")
    row = next((r for r in rows if r.get("name") == "ascScore"), rows[0] if rows else {})
    score = _d(_d(row.get("properties")).get("score"))
    return _num(score.get("current")), _num(score.get("max"))


def _controls(http, tok: str, base: str) -> list[tuple[str, float, float, int]]:
    out = []
    for r in _list(http, tok, f"{base}/Microsoft.Security/secureScoreControls", "2020-01-01"):
        p = _d(r.get("properties"))
        score = _d(p.get("score"))
        name = clean(p.get("displayName"), 160)
        if name and _num(score.get("max")) > 0:
            out.append((name, _num(score.get("current")), _num(score.get("max")), int(_num(p.get("unhealthyResourceCount")))))
    return out


def _assessments(http, tok: str, base: str) -> list[tuple[str, str]]:
    """(recommendation, severity) for every unhealthy resource."""
    out = []
    for a in _list(http, tok, f"{base}/Microsoft.Security/assessments", "2021-06-01", "&$expand=metadata", pages=20):
        p = _d(a.get("properties"))
        name = clean(p.get("displayName"), 200)
        if name and str(_d(p.get("status")).get("code")).lower() == "unhealthy":
            out.append((name, SEV.get(str(_d(p.get("metadata")).get("severity")).lower(), "medium")))
    return out


def _plans(http, tok: str, base: str) -> list[tuple[str, bool, str]]:
    out = []
    for r in _list(http, tok, f"{base}/Microsoft.Security/pricings", "2024-01-01"):
        p = _d(r.get("properties"))
        key = str(r.get("name") or "")
        if not key or p.get("deprecated") is True:
            continue
        tier = str(p.get("pricingTier") or "")
        sub = clean(p.get("subPlan"), 40)
        out.append((PLAN_NAMES.get(key, clean(key, 40)), tier.lower() == "standard",
                    ("Standard" + (f" ({sub})" if sub else "")) if tier.lower() == "standard" else "Free"))
    return out


def _alerts(http, tok: str, base: str, now: datetime) -> list[dict]:
    out = []
    for a in _list(http, tok, f"{base}/Microsoft.Security/alerts", "2022-01-01", pages=5):
        p = _d(a.get("properties"))
        ts = _when(p.get("timeGeneratedUtc")) or _when(p.get("startTimeUtc"))
        if str(p.get("status") or "") not in ("Active", "InProgress") or ts is None or now - ts > timedelta(days=ALERT_DAYS):
            continue
        url = str(p.get("alertUri") or "")
        out.append({"id": clean(a.get("name"), 120), "title": clean(p.get("alertDisplayName"), 200) or "Security alert",
                    "severity": SEV.get(str(p.get("severity")).lower(), "medium"),
                    "status": "in progress" if p.get("status") == "InProgress" else "active", "time": ts.isoformat(),
                    "resource": clean(p.get("compromisedEntity"), 160) or None,
                    "url": url if url.startswith("https://portal.azure.com/") and len(url) <= 600 else None,
                    "description": clean(p.get("description"), 400) or None, "tactic": clean(p.get("intent"), 60) or None})
    return out


def _cost(http, tok: str, base: str, timeframe: str) -> tuple[float, Counter, str | None]:
    body = json.dumps({"type": "ActualCost", "timeframe": timeframe, "dataset": {
        "granularity": "None", "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}},
        "grouping": [{"type": "Dimension", "name": "ServiceName"}]}}).encode()
    doc = _call(http, tok, "POST", f"{ARM}{base}/Microsoft.CostManagement/query?api-version=2023-11-01", body)
    props = _d(doc.get("properties"))
    cols = [str(_d(c).get("name")) for c in props.get("columns") or []]
    i_cost = next((cols.index(c) for c in ("Cost", "PreTaxCost", "CostUSD") if c in cols), None)
    i_svc = cols.index("ServiceName") if "ServiceName" in cols else None
    i_cur = cols.index("Currency") if "Currency" in cols else None
    by: Counter = Counter()
    currency = None
    if i_cost is None:
        return 0.0, by, None
    for row in props.get("rows") or []:
        if not isinstance(row, list) or len(row) <= i_cost:
            continue
        name = clean(row[i_svc], 80) if i_svc is not None and len(row) > i_svc else ""
        by[name or "Other"] += _num(row[i_cost])
        if i_cur is not None and len(row) > i_cur and not currency:
            currency = clean(row[i_cur], 3).upper() or None
    return sum(by.values()), by, currency


def _cost_days(http, tok: str, base: str, now: datetime) -> tuple[float, Counter, str | None]:
    """(last month's total, cost per day from the first of last month until today, currency). Asked with explicit
    dates: the ready-made "last month" period is refused for some subscription types."""
    this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    prev = (this - timedelta(days=1)).replace(day=1)
    body = json.dumps({"type": "ActualCost", "timeframe": "Custom",
                       "timePeriod": {"from": prev.strftime("%Y-%m-%dT00:00:00+00:00"), "to": now.strftime("%Y-%m-%dT23:59:59+00:00")},
                       "dataset": {"granularity": "Daily", "aggregation": {"totalCost": {"name": "Cost", "function": "Sum"}}}}).encode()
    doc = _call(http, tok, "POST", f"{ARM}{base}/Microsoft.CostManagement/query?api-version=2023-11-01", body)
    props = _d(doc.get("properties"))
    cols = [str(_d(c).get("name")) for c in props.get("columns") or []]
    i_cost = next((cols.index(c) for c in ("Cost", "PreTaxCost", "CostUSD") if c in cols), None)
    i_day = cols.index("UsageDate") if "UsageDate" in cols else None
    i_cur = cols.index("Currency") if "Currency" in cols else None
    days: Counter = Counter()
    currency = None
    if i_cost is None or i_day is None:
        raise Skip("Azure returned the daily cost in an unexpected form")
    for row in props.get("rows") or []:
        if not isinstance(row, list) or len(row) <= max(i_cost, i_day):
            continue
        digits = re.sub(r"\D", "", str(row[i_day]))[:8]          # 20261201 or 2026-12-01T00:00:00
        if len(digits) == 8:
            days[f"{digits[:4]}-{digits[4:6]}-{digits[6:]}"] += _num(row[i_cost])
        if i_cur is not None and len(row) > i_cur and not currency:
            currency = clean(row[i_cur], 3).upper() or None
    month = prev.strftime("%Y-%m")
    return sum(v for d, v in days.items() if d.startswith(month)), days, currency


def _advisor_detail(ext: dict) -> str | None:
    """What a saving recommendation is about, from the fields Advisor adds (size, region, term, quantity)."""
    size = ext.get("displaySKU") or ext.get("vmSize") or ext.get("sku") or ext.get("targetSku")
    qty = clean(ext.get("displayQty") or ext.get("qty") or ext.get("targetResourceCount"), 10)
    parts = [clean(size, 50), clean(ext.get("location") or ext.get("region"), 30),
             TERMS.get(str(ext.get("term") or "").upper(), clean(ext.get("term"), 20)), f"quantity {qty}" if qty else ""]
    return ", ".join(p for p in parts if p) or None


def _advisor(http, tok: str, base: str) -> list[dict]:
    out = []
    for r in _list(http, tok, f"{base}/Microsoft.Advisor/recommendations", "2023-01-01", pages=5):
        p = _d(r.get("properties"))
        ext, short = _d(p.get("extendedProperties")), _d(p.get("shortDescription"))
        impacted = clean(p.get("impactedValue"), 120)
        out.append({"category": clean(p.get("category"), 40) or "Other", "impact": clean(p.get("impact"), 10).lower() or None,
                    "title": clean(short.get("problem") or short.get("solution"), 200) or "Recommendation",
                    "resource": None if GUID.match(impacted.lower()) else impacted or None,     # a bare ID names the subscription
                    "detail": _advisor_detail(ext),
                    "saving": _num(ext.get("annualSavingsAmount")) or None,
                    "currency": clean(ext.get("savingsCurrency"), 3).upper() or None})
    return out


# -- All subscriptions --------------------------------------------------------------------------------------------------

def collect(creds: dict, st: dict, http=None, now: datetime | None = None) -> dict:
    from . import cloud_azure_soc as soc
    http = http or providers.http
    now = now or datetime.now(UTC)
    tok = token(creds, st, http)
    subs = subscriptions(http, tok, st)
    active = [s for s in subs if s["state"] == "Enabled"][:MAX_SUBS]
    if not active:
        raise providers.ServiceError(
            "the app can see no enabled subscription: give it the roles Reader, Security Reader and Cost Management "
            "Reader on each subscription (Subscriptions, Access control (IAM), Add role assignment)")
    missing: list[str] = []
    unavailable: dict[str, str] = {}
    got: Counter = Counter()

    def part(key: str, label: str, sub: dict, fn, *args):
        try:
            value = fn(http, tok, *args)
        except Unavailable as e:
            unavailable[key] = str(e)
            return None
        except Skip as e:
            missing.append(f"{label} ({sub['name']}): {e}")
            return None
        got[key] += 1
        return value

    cur = mx = mtd = last = 0.0
    controls: dict[str, list[float]] = {}
    recs: dict[str, dict] = {}
    plans, alerts, advice = [], [], []
    by_service: Counter = Counter()
    daily: Counter = Counter()
    currency = None
    net: dict = {"exposed": [], "rules": [], "nsgs": 0, "public": 0}
    pol: dict = {"resources": 0, "policies": 0, "assignments": [], "standards": []}
    events: list[dict] = []
    for s in active:
        base = f"/subscriptions/{s['id']}/providers"
        score = part("score", "secure score", s, _score, base)
        if score:
            cur, mx = cur + score[0], mx + score[1]
        for name, c, m, unhealthy in part("controls", "score controls", s, _controls, base) or []:
            row = controls.setdefault(name, [0.0, 0.0, 0])
            row[0], row[1], row[2] = row[0] + c, row[1] + m, row[2] + unhealthy
        for name, sev in part("recommendations", "recommendations", s, _assessments, base) or []:
            r = recs.setdefault(name, {"name": name, "severity": sev, "resources": 0, "accounts": set()})
            r["resources"] += 1
            r["accounts"].add(s["name"])
            if RANK[sev] > RANK[r["severity"]]:
                r["severity"] = sev
        plans += [{"account": s["name"], "name": n, "on": on, "tier": tier}
                  for n, on, tier in part("plans", "Defender plans", s, _plans, base) or []]
        alerts += [{**a, "account": s["name"]} for a in part("alerts", "security alerts", s, _alerts, base, now) or []]
        month = part("cost", "cost this month", s, _cost, base, "MonthToDate")
        if month:
            mtd += month[0]
            by_service.update(month[1])
            currency = currency or month[2]
            before = part("cost_days", "cost per day and last month", s, _cost_days, base, now)
            if before:
                last += before[0]
                daily.update(before[1])
        advice += [{**a, "account": s["name"]} for a in part("savings", "Advisor", s, _advisor, base) or []]
        n = part("network", "network rules", s, soc.network, base, s["name"])
        if n:
            net["exposed"] += n["exposed"]
            net["rules"] += n["rules"]
            net["nsgs"] += n["nsgs"]
            net["public"] += n["public"]
        p = part("policy", "Azure Policy", s, soc.policy, base, s["name"])
        if p:
            pol["resources"] += p["resources"]
            pol["policies"] += p["policies"]
            pol["assignments"] += p["assignments"]
        pol["standards"] += part("standards", "regulatory compliance", s, soc.standards, base, s["name"]) or []
        events += part("activity", "activity log", s, soc.activity, base, s["name"], now) or []
    try:        # optional: a tenant without the permission or the licence is told so on the page, not as an error
        signins = soc.signins(creds, st, http, now)
    except Skip as e:
        missing.append(f"sign-in attacks (Entra ID): {e}")
        signins = None
    except providers.ServiceError as e:         # Microsoft Graph not reachable (not approved on the egress proxy yet)
        signins = {"available": False, "why": clean(str(e), 300), "failed": 0, "users": 0, "attacks": []}

    rec_rows = sorted(({**r, "accounts": sorted(r["accounts"])} for r in recs.values()),
                      key=lambda r: (-RANK[r["severity"]], -r["resources"], r["name"]))
    saving_rows = sorted((a for a in advice if a["category"].lower() == "cost"), key=lambda a: -(a["saving"] or 0))
    return {
        "accounts": subs[:100],
        "score": ({"percent": round(cur / mx * 100, 1), "current": round(cur, 1), "max": round(mx, 1), "label": None}
                  if got["score"] and mx > 0 else None),
        "controls": (sorted(({"name": n, "current": round(v[0], 1), "max": round(v[1], 1), "unhealthy": int(v[2])}
                             for n, v in controls.items() if v[1] > v[0]), key=lambda c: c["current"] - c["max"])[:15]
                     if got["controls"] else None),
        "recommendations": rec_rows[:60] if got["recommendations"] else None,
        "rec_counts": dict(Counter(r["severity"] for r in rec_rows)),
        "plans": plans[:400] if got["plans"] else None,
        "alerts": (sorted(sorted(alerts, key=lambda a: a["time"], reverse=True),
                          key=lambda a: -RANK[a["severity"]])[:50] if got["alerts"] else None),
        "cost": ({"currency": currency, "month_to_date": round(mtd, 2), "last_month": round(last, 2) if got["cost_days"] else None,
                  "by_service": [{"name": n, "amount": round(v, 2)} for n, v in by_service.most_common(12) if v > 0],
                  "daily": [{"d": d, "amount": round(v, 2)} for d, v in sorted(daily.items())][-62:] if got["cost_days"] else None}
                 if got["cost"] else None),
        "savings": ([{"title": a["title"], "impact": a["impact"], "resource": a["resource"], "detail": a["detail"], "account": a["account"],
                      "saving": a["saving"], "currency": a["currency"], "period": "year"} for a in saving_rows[:30]]
                    if got["savings"] else None),
        "advisor_counts": dict(Counter(a["category"] for a in advice)),
        "network": ({**net, "exposed": net["exposed"][:100], "rules": sorted(net["rules"], key=lambda r: -r["attached"])[:100]}
                    if got["network"] else None),
        "policy": ({**pol, "assignments": sorted(pol["assignments"], key=lambda a: -a["resources"])[:20], "standards": pol["standards"][:30]}
                   if got["policy"] or got["standards"] else None),
        "activity": (sorted(sorted(events, key=lambda e: e["time"], reverse=True), key=lambda e: -RANK[e["severity"]])[:100]
                     if got["activity"] else None),
        "signins": signins,
        "unavailable": unavailable,
        "missing": missing[:40],
    }


def test(creds: dict, st: dict) -> str:
    tok = token(creds, st, providers.http)
    subs = subscriptions(providers.http, tok, st)
    if not subs:
        raise providers.ServiceError(
            "signed in, but the app can see no subscription yet: give it the roles Reader, Security Reader and Cost "
            "Management Reader on each subscription (Subscriptions, Access control (IAM), Add role assignment)")
    names = ", ".join(s["name"] for s in subs[:5]) + ("…" if len(subs) > 5 else "")
    return f"Signed in to Azure read-only: {len(subs)} subscription(s) visible ({names})"
