# ruff: noqa: E501  (service URLs and help text)
"""Dark web and exposure monitoring: are our own email accounts in public breach data? Runs in the cs-intel worker.

Sources (added on the Integrations page, internet access approved per host like every other integration):

- XposedOrNot (free, api.xposedornot.com). Without a key, accounts are checked one by one (the email address is the
  only thing sent), within the free limit of 25 an hour and 100 a day per server address, and each account is
  re-checked every 30 days. With a free domain key (the domain is verified at xposedornot.com) one call returns
  every breached address of the domain; nothing but the key is sent.
- Have I Been Pwned (paid subscription, haveibeenpwned.com). Domain search for a verified domain: only the domain
  name is sent.

Which accounts are checked: accounts of the configured domains that signed in to Microsoft 365, and the tenant's
administrators and accounts without MFA (from the Microsoft 365 posture). Answers are untrusted: only breach names,
years, exposed data types and the password risk are kept, cleaned and length-limited.
"""

import json
import logging
import time
import urllib.parse
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from . import providers
from .feeds import _status, clean
from .models import ConnectorStatus, ExposedAccount, M365SigninSeen

log = logging.getLogger("cybersentinel.exposure")

KINDS = ("xposedornot", "hibp")
XON = "https://api.xposedornot.com/v1"
HIBP = "https://haveibeenpwned.com/api/v3"
RECHECK = timedelta(days=30)
FREE_PER_HOUR = 20           # the free API allows 25 an hour per address; leave room for tests
FREE_PER_DAY_MAX = 90        # and 100 a day
DOMAIN_EVERY = timedelta(hours=24)
MAX_ACCOUNTS = 20000
PAUSE = 1.0                  # 2 requests a second at most


def domains(settings: dict) -> list[str]:
    return [d.strip().lower() for d in str(settings.get("domains") or "").split(",") if d.strip()]


def _own(account: str, doms: list[str]) -> bool:
    dom = account.rsplit("@", 1)[-1] if "@" in account else ""
    return bool(dom) and any(dom == d or dom.endswith("." + d) for d in doms)


def candidates(db: Session, doms: list[str]) -> list[str]:
    """Own accounts to check: administrators and accounts without MFA first, then everyone who signed in."""
    from .connectors import m365
    st = ConnectorStatus.find(db, m365.NAME)
    posture = ((st.detail or {}) if st else {}).get("posture") or {}
    first = [*((posture.get("roles") or {}).get("global_admin_upns") or []),
             *((posture.get("mfa") or {}).get("users_without_mfa") or [])]
    rest = db.execute(select(M365SigninSeen.account).distinct().limit(MAX_ACCOUNTS)).scalars().all()
    out, seen = [], set()
    for a in [*first, *rest]:
        a = str(a or "").strip().lower()
        if a and a not in seen and "@" in a and len(a) <= 256 and _own(a, doms):
            seen.add(a)
            out.append(a)
    return out


def _risk_rank(r: str) -> int:
    return {"plaintext": 3, "easytocrack": 2, "unknown": 1, "hardtocrack": 1}.get(r, 0)


def _breach(name, date, data, risk) -> dict:
    return {"name": clean(name, 80), "date": clean(date, 20), "data": clean(data, 300),
            "password_risk": clean(risk, 20).lower()}


def parse_xon_analytics(doc: dict) -> list[dict]:
    """breach-analytics answer -> breaches (an empty list when the address is in no known breach)."""
    det = ((doc.get("ExposedBreaches") or {}) if isinstance(doc.get("ExposedBreaches"), dict) else {})
    out = []
    for b in (det.get("breaches_details") or [])[:200]:
        if isinstance(b, dict) and b.get("breach"):
            out.append(_breach(b.get("breach"), b.get("xposed_date"), b.get("xposed_data"), b.get("password_risk")))
    return out


def parse_xon_domain(doc: dict, doms: list[str]) -> dict[str, list[dict]]:
    """domain-breaches answer -> {account: breaches}, own domains only."""
    m = doc.get("metrics") if isinstance(doc.get("metrics"), dict) else {}
    info = m.get("Detailed_Breach_Info") if isinstance(m.get("Detailed_Breach_Info"), dict) else {}
    out: dict[str, list[dict]] = {}
    for row in (m.get("Breaches_Details") or [])[:200000]:
        if not isinstance(row, dict):
            continue
        acct, name = str(row.get("email") or "").strip().lower(), str(row.get("breach") or "")
        if not name or not _own(acct, doms) or len(acct) > 256:
            continue
        i = info.get(name) if isinstance(info.get(name), dict) else {}
        out.setdefault(acct, []).append(_breach(name, str(i.get("breached_date") or "")[:10], i.get("xposed_data"),
                                                i.get("password_risk")))
    return out


def parse_hibp_domain(doc: dict, domain: str, catalogue: dict[str, dict]) -> dict[str, list[dict]]:
    """breacheddomain answer ({alias: [breach names]}) -> {account: breaches}."""
    out: dict[str, list[dict]] = {}
    for alias, names in list(doc.items())[:200000]:
        if not isinstance(names, list):
            continue
        acct = f"{str(alias).strip().lower()}@{domain}"
        if len(acct) > 256:
            continue
        rows = []
        for n in names[:200]:
            c = catalogue.get(str(n), {})
            classes = c.get("DataClasses") or []
            pw = "Passwords" in classes
            rows.append(_breach(c.get("Title") or n, c.get("BreachDate"), ";".join(map(str, classes)),
                                "unknown" if pw else ""))
        out[acct] = rows
    return out


def severity(breaches: list[dict]) -> str:
    """high: a password exposed in clear or easy to crack; medium: a password exposed (hashed or unknown);
    low: only other data (address, name, phone)."""
    if any(_risk_rank(b.get("password_risk", "")) >= 2 for b in breaches):
        return "high"
    if any("password" in b.get("data", "").lower() for b in breaches):
        return "medium"
    return "low"


def save(db: Session, source: str, account: str, breaches: list[dict], now: datetime) -> None:
    exposed = bool(breaches)
    stmt = insert(ExposedAccount).values(source=source, account=account, exposed=exposed, breaches=breaches,
                                         first_seen=now if exposed else None, checked_at=now)
    db.execute(stmt.on_conflict_do_update(
        index_elements=["source", "account", "customer_id"],
        set_={"exposed": exposed, "breaches": breaches, "checked_at": now,
              "first_seen": func.coalesce(ExposedAccount.first_seen, stmt.excluded.first_seen) if exposed else None}))


def _xon_account(account: str) -> list[dict]:
    status, data = providers.http("GET", f"{XON}/breach-analytics?email={urllib.parse.quote(account)}")
    if status == 404:
        return []
    return parse_xon_analytics(providers._json(status, data, "XposedOrNot"))


def _checked_since(db: Session, source: str, since: datetime) -> int:
    return db.execute(select(func.count()).select_from(ExposedAccount).where(
        ExposedAccount.source == source, ExposedAccount.checked_at >= since)).scalar_one()


def _domain_due(db: Session, source: str, now: datetime) -> bool:
    last = db.execute(select(func.max(ExposedAccount.checked_at)).where(ExposedAccount.source == source)).scalar()
    return last is None or now - last >= DOMAIN_EVERY


def _domain_result(db: Session, source: str, found: dict[str, list[dict]], now: datetime) -> str:
    for acct, rows in found.items():
        save(db, source, acct, rows, now)
    # Accounts the service no longer lists are kept as checked, not exposed
    for r in db.execute(select(ExposedAccount).where(ExposedAccount.source == source,
                                                     ExposedAccount.account.not_in(list(found) or [""]))).scalars():
        r.exposed, r.breaches, r.checked_at = False, [], now
    held = exposed_count(db, source)
    _status(db, source, success=True, count=held)
    db.commit()
    return f"{len(found)} exposed addresses of the domain"


def run(db: Session, name: str, kind: str, creds: dict, settings: dict, now: datetime | None = None,
        sleep=time.sleep) -> str:
    """One scheduled round for an exposure integration. Returns a short result line."""
    now = now or datetime.now(UTC)
    doms = domains(settings)
    if not doms:
        raise providers.ServiceError("no email domain set")
    key = str(creds.get("api_key") or "")
    if kind == "hibp":
        if not key:
            raise providers.ServiceError("an API key is required")
        if not _domain_due(db, name, now):
            return "checked in the last 24 hours"
        status, data = providers.http("GET", f"{HIBP}/breaches")
        catalogue = {str(b.get("Name")): b for b in json.loads(data or b"[]") if isinstance(b, dict)} \
            if status == 200 else {}
        found: dict[str, list[dict]] = {}
        for d in doms:
            status, data = providers.http("GET", f"{HIBP}/breacheddomain/{urllib.parse.quote(d)}",
                                          {"hibp-api-key": key})
            if status != 404:
                found.update(parse_hibp_domain(providers._json(status, data, "Have I Been Pwned"), d, catalogue))
            sleep(PAUSE * 6)    # the cheapest plan allows 10 requests a minute
        return _domain_result(db, name, found, now)
    if key:
        if not _domain_due(db, name, now):
            return "checked in the last 24 hours"
        status, data = providers.http("POST", f"{XON}/domain-breaches/", {"x-api-key": key, "Content-Length": "0"},
                                      b"")
        return _domain_result(db, name, parse_xon_domain(providers._json(status, data, "XposedOrNot"), doms), now)
    per_day = min(FREE_PER_DAY_MAX, max(1, int(settings.get("per_day") or 20)))
    budget = min(FREE_PER_HOUR - _checked_since(db, name, now - timedelta(hours=1)),
                 per_day - _checked_since(db, name, now - timedelta(days=1)))
    checked = {a: t for a, t in db.execute(select(ExposedAccount.account, ExposedAccount.checked_at)
                                           .where(ExposedAccount.source == name)).all()}
    todo = [a for a in candidates(db, doms) if a not in checked or now - checked[a] >= RECHECK]
    todo.sort(key=lambda a: checked.get(a, datetime.min.replace(tzinfo=UTC)))
    done = 0
    for acct in todo[:max(0, budget)]:
        save(db, name, acct, _xon_account(acct), now)
        db.commit()
        done += 1
        sleep(PAUSE)
    held = exposed_count(db, name)
    _status(db, name, success=True, count=held)
    db.commit()
    left = max(0, len(todo) - done)
    return f"{done} accounts checked, {held} exposed" + (f", {left} waiting for the daily limit" if left else "")


def exposed_count(db: Session, source: str | None = None) -> int:
    q = select(func.count(func.distinct(ExposedAccount.account))).where(ExposedAccount.exposed.is_(True))
    if source:
        q = q.where(ExposedAccount.source == source)
    return db.execute(q).scalar_one()


def xon_test(creds: dict, settings: dict) -> str:
    if creds.get("api_key"):
        status, data = providers.http("POST", f"{XON}/domain-breaches/",
                                      {"x-api-key": creds["api_key"], "Content-Length": "0"}, b"")
        providers._json(status, data, "XposedOrNot")
        return "Domain key accepted"
    status, data = providers.http("GET", f"{XON}/breaches?domain=xposedornot.com")   # no account data sent
    if status not in (200, 404):
        providers._json(status, data, "XposedOrNot")
    return "XposedOrNot reachable (free mode: accounts are checked one by one)"


def hibp_test(creds: dict, settings: dict) -> str:
    status, data = providers.http("GET", f"{HIBP}/subscription/status", {"hibp-api-key": creds.get("api_key", "")})
    doc = providers._json(status, data, "Have I Been Pwned")
    return f"API key accepted ({clean(doc.get('SubscriptionName'), 40) or 'subscription active'})"


TEST = {"xposedornot": xon_test, "hibp": hibp_test}


def accounts(db: Session) -> list[dict]:
    """Exposed accounts over every source, worst first (for the Identity page and the Findings tab)."""
    rows = db.execute(select(ExposedAccount).where(ExposedAccount.exposed.is_(True))).scalars().all()
    by: dict[str, dict] = {}
    for r in rows:
        a = by.setdefault(r.account, {"account": r.account, "breaches": [], "sources": [], "first_seen": r.first_seen,
                                      "checked_at": r.checked_at})
        a["sources"].append(r.source)
        names = {b["name"] for b in a["breaches"]}
        a["breaches"] += [b for b in (r.breaches or []) if b.get("name") not in names]
        if r.first_seen and (a["first_seen"] is None or r.first_seen < a["first_seen"]):
            a["first_seen"] = r.first_seen
        a["checked_at"] = max(a["checked_at"], r.checked_at)
    out = []
    for a in by.values():
        a["severity"] = severity(a["breaches"])
        a["latest"] = max((b.get("date") or "" for b in a["breaches"]), default="")
        out.append(a)
    rank = {"high": 3, "medium": 2, "low": 1}
    return sorted(out, key=lambda a: (-rank[a["severity"]], a["account"]))


def summary(db: Session) -> dict:
    checked = db.execute(select(func.count(func.distinct(ExposedAccount.account)))).scalar_one()
    last = db.execute(select(func.max(ExposedAccount.checked_at))).scalar()
    return {"checked": checked, "exposed": exposed_count(db), "last_check": last}


def coverage(db: Session, now: datetime | None = None) -> list[dict]:
    """Per exposure integration: which domains, how many own accounts are known, how many were checked, how many
    still wait for the daily limit, and when the backlog is done (free mode checks a set number a day)."""
    import math

    from . import integrations as ig
    now = now or datetime.now(UTC)
    out = []
    for r in ig.added(db):
        if r.template not in KINDS:
            continue
        st = ig.settings(db, r.name)
        doms = domains(st)
        keyed = "api_key" in (r.secret_fields or []) or r.template == "hibp"
        cands = candidates(db, doms) if doms else []
        rows = {a: t for a, t in db.execute(select(ExposedAccount.account, ExposedAccount.checked_at)
                                            .where(ExposedAccount.source == r.name)).all()}
        checked = sum(1 for a in cands if a in rows) if not keyed else len(rows)
        waiting = 0 if keyed else len(cands) - checked
        per_day = min(FREE_PER_DAY_MAX, max(1, int(st.get("per_day") or 20)))
        out.append({
            "name": r.name, "label": r.label or ig.BY_NAME[r.template].label, "enabled": r.enabled,
            "mode": "domain" if keyed else "per account", "domains": doms, "known_accounts": len(cands),
            "checked": checked, "waiting": waiting, "per_day": None if keyed else per_day,
            "checked_24h": _checked_since(db, r.name, now - timedelta(days=1)),
            "days_to_finish": 0 if keyed or not waiting else math.ceil(waiting / per_day),
            "exposed": exposed_count(db, r.name), "next_recheck": min(rows.values(), default=None) and
            min(rows.values()) + (DOMAIN_EVERY if keyed else RECHECK)})
    return out


def checked_accounts(db: Session, limit: int = 5000) -> list[dict]:
    """Every checked account (exposed or not) with its last check and next re-check."""
    rows = db.execute(select(ExposedAccount).order_by(ExposedAccount.exposed.desc(), ExposedAccount.account)
                      .limit(limit)).scalars().all()
    return [{"account": r.account, "source": r.source, "exposed": r.exposed, "breaches": len(r.breaches or []),
             "severity": severity(r.breaches or []) if r.exposed else None, "checked_at": r.checked_at,
             "next_check": r.checked_at + RECHECK} for r in rows]
