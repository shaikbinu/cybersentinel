# ruff: noqa: E501  (service URLs and help text)
"""Dark web monitoring detail beyond public breaches: credentials stolen by infostealer malware, access offered for
sale, leaks and mentions. Two ways in:

- Free infostealer domain summary (Hudson Rock community API, cavalier.hudsonrock.com, added on the Integrations
  page and approved under Internet access like every other host). Only the domain name is sent. It returns counts
  (employee and user credentials captured from infected computers, the newest infection dates), the login pages
  involved, malware families and password strength: no accounts and no passwords. Kept once a day per domain.
- Import of a report an administrator obtained elsewhere (CSV or JSON from a dark web or infostealer service): every
  row becomes a record with the account, the site the credential was captured on, the infection date, the computer
  and the place it was found. Passwords are never stored, only whether the report included one.

Severity: a stolen credential for Microsoft 365, the organisation's own sites or remote access (VPN, SSO, firewall
portals) is high, critical when infected in the last 30 days; other websites medium. Access offered for sale is high.
"""

import csv
import hashlib
import io
import json
import logging
import re
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from . import providers
from .feeds import _status, clean
from .models import DarkwebImport, DarkwebRecord

log = logging.getLogger("cybersentinel.darkweb")
HR = "https://cavalier.hudsonrock.com/api/json/v2/osint-tools"
HR_EVERY = timedelta(hours=24)
RECENT = timedelta(days=30)
OLD = timedelta(days=365)
MAX_ROWS = 50000
MAX_BYTES = 20 * 1024 * 1024
KINDS = ("stealer_log", "for_sale", "breach", "mention")
M365_HOSTS = ("login.microsoftonline.com", "login.microsoft.com", "login.live.com", "outlook.office.com",
              "outlook.office365.com", "portal.office.com", "www.office.com", "office.com", "account.microsoft.com",
              "myaccount.microsoft.com", "mysignins.microsoft.com", "portal.azure.com", "admin.microsoft.com")
REMOTE_WORDS = ("vpn", "sslvpn", "remote", "citrix", "rdweb", "rdp", "anyconnect", "globalprotect", "fortinet",
                "forticlient", "sophos", "okta", "sso", "adfs", "duo", "pulse", "vmware", "horizon", "webmail", "owa")
FIELDS = {
    "account": ("account", "email", "e-mail", "login", "username", "user", "user name", "captured credential",
                "credential", "employee", "identity", "mail"),
    "site": ("url", "site", "website", "web site", "login url", "domain", "host", "asset", "affected asset",
             "affected assets", "target"),
    "password": ("password", "pass", "pwd", "passwd", "secret"),
    "infected_at": ("infected", "infected at", "infected_at", "infection date", "date infected", "date compromised",
                    "compromised", "compromised at", "date", "leak date", "breach date", "found", "first seen",
                    "detected"),
    "machine": ("computer", "computer name", "computer_name", "hostname", "host name", "machine", "machine name",
                "device"),
    "ip": ("ip", "ip address", "ip_address", "machine ip"),
    "venue": ("source", "venue", "marketplace", "market", "channel", "forum", "trafficked by", "found on"),
    "status": ("status", "state"),
    "kind": ("type", "kind", "category", "finding type", "finding"),
}
_DATE_FORMATS = ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%d/%m/%Y", "%m/%d/%Y", "%b %d, %Y", "%B %d, %Y", "%d %b %Y",
                 "%d %B %Y", "%d.%m.%Y", "%Y/%m/%d")
_TOKEN = re.compile(r"^([A-Za-z0-9_\-=.%]{24,}|[0-9a-fA-F\-]{16,})$")     # tokens, ids, UUIDs


def _norm(h: str) -> str:
    return re.sub(r"[\s_\-]+", " ", str(h or "").strip().lower())


_ALIAS = {_norm(a): f for f, names in FIELDS.items() for a in names}


def parse_date(v: Any) -> datetime | None:
    t = str(v or "").strip()
    if not t:
        return None
    try:
        dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
        return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)
    except ValueError:
        pass
    t = re.sub(r"^(infected|compromised|found)\s+", "", t, flags=re.I)
    for f in _DATE_FORMATS:
        try:
            return datetime.strptime(t, f).replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


def safe_url(u: Any) -> tuple[str, str]:
    """(url without query, fragment or token-like path parts, host). Reset links carry live tokens: never kept."""
    t = str(u or "").strip()
    if not t:
        return "", ""
    if "://" not in t:
        t = "https://" + t
    try:
        p = urllib.parse.urlsplit(t)
    except ValueError:
        return "", ""
    host = (p.hostname or "").lower().strip(".")
    if not host or not re.match(r"^[a-z0-9.\-*]+$", host):
        return "", ""
    parts = ["…" if _TOKEN.match(x) else x for x in p.path.split("/")]
    path = "/".join(parts).rstrip("/")
    return clean(f"{p.scheme}://{host}{path}", 500), clean(host, 255)


def category(host: str, own: set[str]) -> str:
    h = host.lower()
    if any(h == o or h.endswith("." + o) for o in own):
        return "own"
    if h in M365_HOSTS or h.endswith(".sharepoint.com") or h.endswith(".microsoftonline.com"):
        return "m365"
    if any(w in re.split(r"[.\-]", h) for w in REMOTE_WORDS):
        return "remote"
    return "other"


def severity(kind: str, cat: str, infected: datetime | None, password: bool, now: datetime) -> str:
    recent = bool(infected and now - infected <= RECENT)
    if kind == "for_sale":
        return "critical" if recent else "high"
    if kind == "stealer_log":
        if cat in ("own", "m365", "remote"):
            # older infections rank lower: the password may have changed since (still to be confirmed)
            return "critical" if recent else "high" if infected is None or now - infected <= OLD else "medium"
        return "medium"
    if kind == "breach":
        return "medium" if password else "low"
    return "medium"


def _kind(raw: str, status: str, account: str, site: str) -> str:
    t = f"{raw} {status}".lower()
    if any(w in t for w in ("sale", "market", "auction", "selling", "access broker")):
        return "for_sale"
    if any(w in t for w in ("stealer", "infostealer", "infected", "malware", "bot log")):
        return "stealer_log"
    if any(w in t for w in ("breach", "leak", "combo", "dump", "database")):
        return "breach"
    if any(w in t for w in ("forum", "chatter", "telegram", "mention", "channel", "paste")):
        return "mention"
    return "stealer_log" if account and site else "breach" if account else "mention"


def _rows_from(content: str, filename: str) -> list[dict]:
    text = content.lstrip("﻿").strip()
    if not text:
        return []
    if filename.lower().endswith(".json") or text[:1] in "[{":
        doc = json.loads(text)
        if isinstance(doc, dict):
            for k in ("findings", "data", "results", "credentials", "records", "items", "rows"):
                if isinstance(doc.get(k), list):
                    doc = doc[k]
                    break
            else:
                doc = [doc]
        return [r for r in doc if isinstance(r, dict)][:MAX_ROWS + 1]
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t|")
    except csv.Error:
        dialect = csv.excel
    return list(csv.DictReader(io.StringIO(text), dialect=dialect))[:MAX_ROWS + 1]


def map_row(raw: dict) -> dict:
    """Known columns only (anything else, which could be a secret under another name, is dropped)."""
    out: dict[str, str] = {}
    for k, v in raw.items():
        f = _ALIAS.get(_norm(k))
        if f and f not in out and v not in (None, ""):
            out[f] = v if isinstance(v, str) else json.dumps(v) if isinstance(v, (dict, list)) else str(v)
    return out


def _key(*parts: Any) -> str:
    return hashlib.sha256("\x1f".join(str(p or "") for p in parts).encode()).hexdigest()[:64]


def parse_import(content: str, filename: str, own: set[str], now: datetime) -> tuple[list[dict], int, int]:
    """Rows of a report as records (no passwords). Returns (records, rows read, rows skipped)."""
    raw = _rows_from(content, filename)
    if len(raw) > MAX_ROWS:
        raise ValueError(f"more than {MAX_ROWS} rows; split the report")
    out, skipped, seen = [], 0, set()
    for r in raw:
        m = map_row(r)
        account = clean(m.get("account"), 256).lower()
        if account and "@" not in account and m.get("site") is None and "." in account:
            m["site"], account = account, ""
        site, host = safe_url(m.get("site"))
        if not account and not host:
            skipped += 1
            continue
        adom = account.rsplit("@", 1)[-1] if "@" in account else ""
        if own and not (adom in own or any(host == o or host.endswith("." + o) for o in own)
                        or any(adom.endswith("." + o) for o in own)):
            skipped += 1     # neither the account nor the site is ours
            continue
        kind = _kind(clean(m.get("kind"), 80), clean(m.get("status"), 80), account, host)
        infected = parse_date(m.get("infected_at"))
        cat = category(host, own) if host else ("own" if adom in own else "other")
        pw = bool(str(m.get("password") or "").strip())
        k = _key(kind, account, host, site, infected.date() if infected else "", clean(m.get("machine"), 128))
        if k in seen:
            continue
        seen.add(k)
        out.append({"key": k, "kind": kind, "account": account, "site": site, "site_host": host, "category": cat,
                    "severity": severity(kind, cat, infected, pw, now), "infected_at": infected,
                    "machine": clean(m.get("machine"), 128) or None, "ip": clean(m.get("ip"), 64) or None,
                    "venue": clean(m.get("venue"), 128) or None, "status": clean(m.get("status"), 64) or None,
                    "password_included": pw, "details": {}, "found_at": now})
    return out, len(raw), skipped


def import_report(db: Session, content: str, filename: str, label: str | None, by: str, own: set[str],
                  now: datetime | None = None) -> DarkwebImport:
    now = now or datetime.now(UTC)
    records, total, skipped = parse_import(content, filename, own, now)
    imp = DarkwebImport(filename=clean(filename, 200) or "report", label=clean(label, 120) or None, imported_by=by,
                        imported_at=now, rows=total, accepted=0, skipped=skipped)
    db.add(imp)
    db.flush()
    src = f"import:{imp.id}"
    for i in range(0, len(records), 2000):
        chunk = [{**r, "source": src, "import_id": imp.id} for r in records[i:i + 2000]]
        db.execute(insert(DarkwebRecord).values(chunk).on_conflict_do_nothing())
    imp.accepted = len(records)
    return imp


# Free infostealer domain summary --------------------------------------------------------------------------------

def _n(v: Any) -> int:
    return int(v) if isinstance(v, int | float) else 0


def parse_hr_domain(doc: dict, domain: str) -> dict:
    """The parts worth keeping (counts, dates, login pages without tokens, malware families, password strength)."""
    data = doc.get("data") if isinstance(doc.get("data"), dict) else {}

    def urls(key: str, limit: int) -> list[dict]:
        out = []
        for x in (data.get(key) or [])[:200]:
            if isinstance(x, dict):
                u, h = safe_url(x.get("url"))
                if u:
                    out.append({"url": u, "count": _n(x.get("occurrence"))})
        return sorted(out, key=lambda x: -x["count"])[:limit]

    fam = doc.get("stealerFamilies") if isinstance(doc.get("stealerFamilies"), dict) else {}
    families = sorted(({"name": clean(k, 40), "count": _n(v)} for k, v in fam.items() if k != "total" and _n(v)),
                      key=lambda x: -x["count"])[:10]

    def strength(key: str) -> dict:
        p = doc.get(key) if isinstance(doc.get(key), dict) else {}
        return {"total": _n(p.get("totalPass")), **{k: _n((p.get(k) or {}).get("qty")) if isinstance(p.get(k), dict) else 0
                                                    for k in ("too_weak", "weak", "medium", "strong")}}

    av = doc.get("antiviruses") if isinstance(doc.get("antiviruses"), dict) else {}
    third = [{"domain": clean(x.get("domain"), 120), "count": _n(x.get("occurrence"))}
             for x in (doc.get("thirdPartyDomains") or [])[:50] if isinstance(x, dict)]
    every = []
    for x in (data.get("all_urls") or [])[:300]:
        if isinstance(x, dict):
            u, _ = safe_url(x.get("url"))
            if u:
                t = str(x.get("type") or "").lower()
                every.append({"url": u, "type": "employee" if t.startswith("employee") else "user" if t in ("user", "client")
                              else clean(t, 20), "count": _n(x.get("occurrence"))})
    return {"domain": domain, "employees": _n(doc.get("employees")), "users": _n(doc.get("users")),
            "third_parties": _n(doc.get("third_parties")), "total": _n(doc.get("total")),
            "last_employee": (parse_date(doc.get("last_employee_compromised")) or None),
            "last_user": (parse_date(doc.get("last_user_compromised")) or None),
            "employee_urls": urls("employees_urls", 30), "user_urls": urls("clients_urls", 15),
            "families": families, "employee_passwords": strength("employeePasswords"),
            "user_passwords": strength("userPasswords"),
            "antivirus": [{"name": clean(x.get("name"), 60), "count": _n(x.get("count"))}
                          for x in (av.get("list") or [])[:20] if isinstance(x, dict)],
            "antivirus_summary": {"total": _n(av.get("total")), "found_pct": av.get("found") if isinstance(av.get("found"), int | float) else None,
                                  "not_found_pct": av.get("not_found") if isinstance(av.get("not_found"), int | float) else None,
                                  "free_pct": av.get("free") if isinstance(av.get("free"), int | float) else None},
            "third_party_domains": third, "urls": sorted(every, key=lambda x: (-x["count"], x["url"]))[:300],
            "total_urls": _n(doc.get("totalUrls")),
            "applications": [clean(x.get("keyword"), 40) for x in (doc.get("applications") or [])[:20] if isinstance(x, dict)]}


def _jsonable(d: dict) -> dict:
    return {k: (v.isoformat() if isinstance(v, datetime) else v) for k, v in d.items()}


def summary_severity(s: dict, now: datetime) -> str | None:
    if not s.get("employees"):
        return None
    last = s.get("last_employee")
    return "high" if last and now - last <= timedelta(days=90) else "medium"


EMAIL_RECHECK = timedelta(days=30)
EMAIL_PER_DAY = 1000
EMAIL_PER_RUN = 120          # one run an hour by default: about 1 minute of lookups
EMAIL_PAUSE = 0.5            # the free endpoints allow about 50 requests in 10 seconds; stay far below
EMAIL_CHECK = "email check"  # status of records made by the per-account lookup


def parse_hr_email(doc: dict) -> list[dict]:
    """Infected computers that held this address: date, computer, OS, malware path, antivirus, partial IP, the
    number of corporate and personal logins on it, and the top logins and passwords exactly as the service masks
    them (only first and last characters; an unmasked password is never kept)."""
    out = []
    for x in (doc.get("stealers") or [])[:20]:
        if not isinstance(x, dict):
            continue
        out.append({"infected_at": parse_date(x.get("date_compromised")), "machine": clean(x.get("computer_name"), 128) or None,
                    "ip": clean(x.get("ip"), 64) or None,
                    "details": {"os": clean(x.get("operating_system"), 120), "malware_path": clean(x.get("malware_path"), 300),
                                "antivirus": [clean(a, 60) for a in (x.get("antiviruses") or [])[:8] if isinstance(a, str)],
                                "corporate_logins": _n(x.get("total_corporate_services")),
                                "personal_logins": _n(x.get("total_user_services")),
                                # as the service returns them: masked (first and last character only)
                                "top_logins": [clean(v, 120) for v in (x.get("top_logins") or [])[:10] if isinstance(v, str) and v],
                                "top_passwords": [clean(v, 120) for v in (x.get("top_passwords") or [])[:10]
                                                  if isinstance(v, str) and "*" in v]}})
    return out


def _emails_checked(db: Session, name: str) -> dict[str, datetime]:
    rows = db.execute(select(DarkwebRecord.account, func.max(DarkwebRecord.found_at))
                      .where(DarkwebRecord.source == name, DarkwebRecord.status == EMAIL_CHECK)
                      .group_by(DarkwebRecord.account)).all()
    return {a: t for a, t in rows}


def save_email(db: Session, name: str, account: str, found: list[dict], now: datetime) -> None:
    db.execute(delete(DarkwebRecord).where(DarkwebRecord.source == name, DarkwebRecord.account == account,
                                           DarkwebRecord.status == EMAIL_CHECK))
    if not found:
        db.add(DarkwebRecord(source=name, key=_key("clean", account), kind="email_clean", account=account,
                             category="own", severity="low", status=EMAIL_CHECK, details={}, found_at=now))
        return
    for f in found:
        db.add(DarkwebRecord(source=name, key=_key("email", account, f["infected_at"], f["machine"]), kind="stealer_log",
                             account=account, site="", site_host="", category="own",
                             severity=severity("stealer_log", "own", f["infected_at"], False, now),
                             infected_at=f["infected_at"], machine=f["machine"], ip=f["ip"], venue="Infostealer logs",
                             status=EMAIL_CHECK, details=f["details"], found_at=now))


def failed_accounts(db: Session, days: int = 30) -> dict[str, int]:
    """Own Microsoft 365 accounts with failed sign-ins in the last days: account -> number of failures."""
    from .models import Alert
    since = datetime.now(UTC) - timedelta(days=days)
    acct = func.lower(Alert.raw["user"].astext)
    rows = db.execute(select(acct, func.count()).where(Alert.source == "m365", Alert.ts >= since,
                                                       Alert.rule_groups.any("authentication_failed"))
                      .group_by(acct)).all()
    return {a: n for a, n in rows if a}


def staff_candidates(db: Session, doms: list[str]) -> list[str]:
    """Addresses to look up: those with failed sign-ins first (most failures first), then administrators and
    accounts without MFA, then everyone who signs in to Microsoft 365. Own domains only."""
    from .exposure import _own, candidates
    failed = sorted(failed_accounts(db).items(), key=lambda x: -x[1])
    out, seen = [], set()
    for a in [*(a for a, _ in failed), *candidates(db, doms)]:
        a = a.strip().lower()
        if a and a not in seen and "@" in a and len(a) <= 256 and _own(a, doms):
            seen.add(a)
            out.append(a)
    return out


def progress(db: Session, name: str, doms: list[str], settings: dict, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    cands = staff_candidates(db, doms)
    checked = _emails_checked(db, name)
    done = sum(1 for a in cands if a in checked)
    per_day = min(1000, max(1, int(settings.get("per_day") or EMAIL_PER_DAY)))
    waiting = len(cands) - done
    return {"name": name, "domains": doms, "addresses": len(cands), "checked": done, "waiting": waiting,
            "checked_24h": sum(1 for t in checked.values() if now - t < timedelta(days=1)), "per_day": per_day,
            "days_to_finish": -(-waiting // per_day) if waiting else 0,
            "failed_signin_accounts": sum(1 for a in failed_accounts(db) if a in set(cands)),
            "last_check": max(checked.values(), default=None)}


def run_hr(db: Session, name: str, settings: dict, doms: list[str], now: datetime | None = None, sleep=None,
           accounts: list[str] | None = None) -> str:
    """Domain summary once a day, then own staff addresses one by one (each re-checked every 30 days, within a
    daily number). Only the domain name and our own addresses are sent."""
    import time
    now = now or datetime.now(UTC)
    sleep = sleep or time.sleep
    out = []
    last = db.execute(select(func.max(DarkwebRecord.found_at)).where(
        DarkwebRecord.source == name, DarkwebRecord.kind == "domain_summary")).scalar()
    if last is None or now - last >= HR_EVERY - timedelta(minutes=5):
        for d in doms:
            status, data = providers.http("GET", f"{HR}/search-by-domain?domain={urllib.parse.quote(d)}")
            doc = providers._json(status, data, "Infostealer service")
            s = parse_hr_domain(doc, d)
            sev = summary_severity(s, now) or "low"
            stmt = insert(DarkwebRecord).values(
                source=name, key=_key("domain_summary", d), kind="domain_summary", account="", site=d, site_host=d,
                category="own", severity=sev, infected_at=s["last_employee"], details=_jsonable(s), found_at=now)
            db.execute(stmt.on_conflict_do_update(index_elements=["source", "key", "customer_id"], set_={
                "severity": sev, "infected_at": s["last_employee"], "details": stmt.excluded.details, "found_at": now}))
            out.append(f"{d}: {s['employees']} employee and {s['users']} user credentials")
            sleep(EMAIL_PAUSE)
        db.execute(delete(DarkwebRecord).where(DarkwebRecord.source == name, DarkwebRecord.kind == "domain_summary",
                                               DarkwebRecord.site_host.not_in(doms)))
        db.commit()
    if accounts is None:
        accounts = staff_candidates(db, doms)
    per_day = min(1000, max(1, int(settings.get("per_day") or EMAIL_PER_DAY)))
    checked = _emails_checked(db, name)
    budget = per_day - sum(1 for t in checked.values() if now - t < timedelta(days=1))
    todo = [a for a in accounts if a not in checked or now - checked[a] >= EMAIL_RECHECK]
    todo.sort(key=lambda a: checked.get(a, datetime.min.replace(tzinfo=UTC)))
    done = hits = 0
    for acct in todo[:max(0, min(budget, EMAIL_PER_RUN))]:
        status, data = providers.http("GET", f"{HR}/search-by-email?email={urllib.parse.quote(acct)}")
        if status == 404:
            found = []
        else:
            found = parse_hr_email(providers._json(status, data, "Infostealer service"))
        save_email(db, name, acct, found, now)
        db.commit()
        done += 1
        hits += bool(found)
        sleep(EMAIL_PAUSE)
    infected = db.execute(select(func.count(func.distinct(DarkwebRecord.account))).where(
        DarkwebRecord.source == name, DarkwebRecord.status == EMAIL_CHECK, DarkwebRecord.kind == "stealer_log")).scalar_one()
    left = max(0, len(todo) - done)
    out.append(f"{done} staff addresses checked, {hits} new hits, {infected} on infected computers"
               + (f", {left} waiting for the daily limit" if left else ""))
    _status(db, name, success=True, count=infected)
    db.commit()
    return "; ".join(out)


def hr_test(creds: dict, settings: dict) -> str:
    status, data = providers.http("GET", f"{HR}/urls-by-domain?domain=example.com")     # no own data sent
    providers._json(status, data, "Infostealer service")
    return "Infostealer service reachable (free domain summary)"


# Reading -----------------------------------------------------------------------------------------------------------

def record_dict(r: DarkwebRecord) -> dict:
    return {"id": r.id, "kind": r.kind, "account": r.account, "site": r.site, "site_host": r.site_host,
            "category": r.category, "severity": r.severity, "infected_at": r.infected_at, "machine": r.machine,
            "ip": r.ip, "venue": r.venue, "status": r.status, "password_included": r.password_included,
            "source": r.source, "found_at": r.found_at,
            "details": r.details if r.status == EMAIL_CHECK else {}}


SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def by_account(db: Session) -> list[dict]:
    """Stolen credentials grouped per account (worst first), for the page and the Findings tab."""
    rows = db.execute(select(DarkwebRecord).where(DarkwebRecord.kind == "stealer_log")).scalars().all()
    per: dict[str, dict] = {}
    for r in rows:
        key = r.account or f"(account not given) {r.site_host}"
        a = per.setdefault(key, {"account": r.account, "subject": key, "severity": "low", "sites": [], "categories": set(),
                                 "latest": None, "machines": set(), "count": 0})
        a["count"] += 1
        a["sites"].append(r.site_host)
        a["categories"].add(r.category)
        if r.machine:
            a["machines"].add(r.machine)
        if SEV_RANK[r.severity] > SEV_RANK[a["severity"]]:
            a["severity"] = r.severity
        if r.infected_at and (a["latest"] is None or r.infected_at > a["latest"]):
            a["latest"] = r.infected_at
    out = []
    for a in per.values():
        a["sites"] = sorted({x for x in a["sites"] if x})
        a["categories"] = sorted(a["categories"])
        a["machines"] = sorted(a["machines"])[:5]
        out.append(a)
    return sorted(out, key=lambda a: (-SEV_RANK[a["severity"]], -(a["latest"].timestamp() if a["latest"] else 0)))


def infections(db: Session, now: datetime | None = None) -> list[dict]:
    """One row per infected computer per account (the Compromised table), newest infection first, with whether the
    account is active in Microsoft 365 and its failed sign-ins in the last 30 days."""
    from .models import M365SigninSeen
    now = now or datetime.now(UTC)
    rows = db.execute(select(DarkwebRecord).where(DarkwebRecord.kind == "stealer_log", DarkwebRecord.account != "")
                      .order_by(DarkwebRecord.infected_at.desc().nulls_last()).limit(5000)).scalars().all()
    accts = sorted({r.account for r in rows})
    last: dict[str, datetime] = {}
    for i in range(0, len(accts), 500):
        for a, t in db.execute(select(M365SigninSeen.account, func.max(M365SigninSeen.last_seen))
                               .where(M365SigninSeen.account.in_(accts[i:i + 500])).group_by(M365SigninSeen.account)):
            last[a] = t
    failed = failed_accounts(db)
    out = []
    for r in rows:
        d = r.details or {}
        out.append({**record_dict(r), "age_days": (now - r.infected_at).days if r.infected_at else None,
                    "os": d.get("os"), "malware_path": d.get("malware_path"), "antivirus": d.get("antivirus") or [],
                    "corporate_logins": d.get("corporate_logins"), "personal_logins": d.get("personal_logins"),
                    "top_logins": d.get("top_logins") or [], "top_passwords": d.get("top_passwords") or [],
                    "m365_last_signin": last.get(r.account), "m365_active": bool(last.get(r.account)
                                                                                 and now - last[r.account] <= timedelta(days=30)),
                    "failed_signins_30d": failed.get(r.account, 0)})
    return out


def domain_events(db: Session, now: datetime | None = None) -> list[dict]:
    """The newest employee and user infections from the domain summary. The free service does not name the account:
    a staff infection found on the same day is shown as the likely match, otherwise the row stays unattributed."""
    now = now or datetime.now(UTC)
    by_day: dict[str, list[str]] = {}
    for r in db.execute(select(DarkwebRecord.account, DarkwebRecord.infected_at).where(
            DarkwebRecord.kind == "stealer_log", DarkwebRecord.account != "", DarkwebRecord.infected_at.is_not(None))):
        by_day.setdefault(r.infected_at.date().isoformat(), []).append(r.account)
    out = []
    for s in domain_summaries(db):
        for who, key, urls in (("employee", "last_employee", "employee_urls"), ("user", "last_user", "user_urls")):
            when = parse_date(s.get(key))
            if not when or not s.get("employees" if who == "employee" else "users"):
                continue
            match = sorted(set(by_day.get(when.date().isoformat(), []))) if who == "employee" else []
            age = (now - when).days
            sev = ("critical" if age <= 30 else "high" if age <= 365 else "medium") if who == "employee" else \
                ("high" if age <= 30 else "medium" if age <= 365 else "low")
            out.append({"domain": s.get("domain"), "who": who, "infected_at": when, "age_days": age,
                        "urls": [u.get("url") for u in (s.get(urls) or [])[:5]], "likely_account": match,
                        "severity": sev, "total": s.get("employees" if who == "employee" else "users")})
    return out


def compromised_accounts(db: Session) -> dict[str, dict]:
    """account -> {infections, latest, severity} (for flags on M365 Security)."""
    out: dict[str, dict] = {}
    for a in by_account(db):
        if a["account"]:
            out[a["account"]] = {"infections": a["count"], "latest": a["latest"], "severity": a["severity"]}
    return out


def domain_summaries(db: Session) -> list[dict]:
    rows = db.execute(select(DarkwebRecord).where(DarkwebRecord.kind == "domain_summary")
                      .order_by(DarkwebRecord.site_host)).scalars().all()
    return [{**(r.details or {}), "severity": r.severity, "checked_at": r.found_at, "source": r.source} for r in rows]


def overview(db: Session) -> dict:
    counts = dict(db.execute(select(DarkwebRecord.kind, func.count()).group_by(DarkwebRecord.kind)).all())
    accts = by_account(db)
    latest = db.execute(select(func.max(DarkwebRecord.infected_at)).where(DarkwebRecord.kind == "stealer_log")).scalar()
    return {"tiles": {"stolen_credentials": counts.get("stealer_log", 0), "accounts": len([a for a in accts if a["account"]]),
                      "important": sum(1 for a in accts if set(a["categories"]) & {"own", "m365", "remote"}),
                      "for_sale": counts.get("for_sale", 0), "leaks": counts.get("breach", 0),
                      "mentions": counts.get("mention", 0), "latest_infection": latest,
                      "machines": len({m for a in accts for m in a["machines"]})},
            "accounts": accts[:2000], "domains": domain_summaries(db), "infections": infections(db),
            "domain_events": domain_events(db),
            "emails_checked": db.execute(select(func.count(func.distinct(DarkwebRecord.account))).where(
                DarkwebRecord.status == EMAIL_CHECK)).scalar_one()}
