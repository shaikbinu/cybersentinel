# ruff: noqa: E501  (finding text)
"""Email Security: SPF, DKIM, DMARC, MX, MTA-STS and TLS reporting records of our own mail domains, read from public
DNS. Runs in the cs-intel worker, added on the Integrations page ("Email domain security (DNS)").

Lookups go through DNS over HTTPS (cloudflare-dns.com, approved under Internet access like every other host), so the
worker needs no direct DNS access to the internet. Only public record names of our own domains are sent, for example
_dmarc.example.com: never mail, addresses or logs. Nothing is changed anywhere: the page says what to fix.

Results are kept in core.connector_status under the integration's name (detail.domains), replaced on every check.
"""

import json
import re
import urllib.parse
from datetime import UTC, datetime

from sqlalchemy.orm import Session

from . import providers
from .feeds import _status, clean
from .models import ConnectorStatus

DOH = "https://cloudflare-dns.com/dns-query"
TYPES = {"A": 1, "CNAME": 5, "MX": 15, "TXT": 16}
# DKIM selectors cannot be listed from DNS: these are the ones mail services use by default.
SELECTORS = ("selector1", "selector2", "google", "default", "k1", "k2", "s1", "s2", "dkim", "mail", "smtp", "mxvault")
MAX_DOMAINS = 20
DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SPF_LOOKUPS = ("include:", "a", "a:", "mx", "mx:", "ptr", "exists:", "redirect=")
POINTS = {"good": 0, "info": 0, "warn": 1, "bad": 3}


class DnsError(providers.ServiceError):
    pass


def resolve(name: str, rtype: str, http=None) -> list[str]:
    """Records of one type (text form), [] when there are none. Raises DnsError when the resolver fails."""
    http = http or providers.http
    q = urllib.parse.urlencode({"name": name, "type": rtype})
    status, data = http("GET", f"{DOH}?{q}", headers={"Accept": "application/dns-json"}, max_bytes=256 * 1024)
    if status != 200:
        raise DnsError(f"DNS over HTTPS answered {status}")
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        raise DnsError("DNS over HTTPS sent an answer that is not JSON") from None
    rcode = doc.get("Status") if isinstance(doc, dict) else None
    if rcode == 3:            # NXDOMAIN: the name does not exist
        return []
    if rcode != 0:
        raise DnsError(f"DNS lookup of {name} failed (code {rcode})")
    want = TYPES[rtype]
    return [txt(a.get("data")) if rtype == "TXT" else clean(a.get("data"), 300)
            for a in doc.get("Answer") or [] if isinstance(a, dict) and a.get("type") == want][:40]


def txt(data) -> str:
    """A TXT record as one string: quoted pieces joined, quotes removed."""
    s = str(data or "")
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', s)
    return clean("".join(parts) if parts else s, 2000)


def _tags(record: str) -> dict[str, str]:
    out = {}
    for part in record.split(";"):
        k, _, v = part.strip().partition("=")
        if k:
            out[k.strip().lower()] = v.strip()
    return out


def check_spf(records: list[str]) -> dict:
    spf = [r for r in records if r.lower().startswith("v=spf1")]
    if not spf:
        return {"state": "bad", "record": None, "summary": "No SPF record: anyone can send mail that claims to be from this domain.",
                "fix": "Publish one TXT record starting v=spf1 that lists your mail services and ends with -all."}
    if len(spf) > 1:
        return {"state": "bad", "record": spf[0], "summary": f"{len(spf)} SPF records: receivers treat this as an error and SPF fails.",
                "fix": "Merge them into a single v=spf1 TXT record."}
    rec = spf[0]
    terms = rec.lower().split()[1:]
    lookups = sum(1 for t in terms if t.lstrip("+-~?").startswith(SPF_LOOKUPS) and t.lstrip("+-~?") not in ("all",))
    end = next((t for t in terms if t.endswith("all")), "")
    if end in ("+all", "all"):
        state, summary = "bad", "SPF ends with +all, which allows every server on the internet to send as this domain."
        fix = "End the record with -all (or ~all while you check the list)."
    elif end == "?all" or not end:
        state, summary = "warn", "SPF does not say what to do with other servers (no -all or ~all), so it protects little."
        fix = "End the record with -all."
    elif end == "~all":
        state, summary = "warn", "SPF ends with ~all (soft fail): mail from unlisted servers is only marked, not refused."
        fix = "When DMARC reports show only your own services, change ~all to -all."
    else:
        state, summary, fix = "good", "SPF lists your senders and refuses every other server (-all).", ""
    if lookups > 10:
        state = "bad"
        summary += f" It needs about {lookups} DNS lookups; more than 10 makes SPF fail."
        fix = (fix + " " if fix else "") + "Reduce include: entries (flatten or remove unused services)."
    return {"state": state, "record": rec, "summary": summary, "fix": fix, "lookups": lookups}


def check_dmarc(records: list[str]) -> dict:
    dm = [r for r in records if r.lower().startswith("v=dmarc1")]
    if not dm:
        return {"state": "bad", "record": None, "policy": None,
                "summary": "No DMARC record: forged mail from this domain is delivered and you get no reports about it.",
                "fix": "Publish TXT _dmarc.<domain>: v=DMARC1; p=none; rua=mailto:<reports address>, then move to quarantine and reject."}
    if len(dm) > 1:
        return {"state": "bad", "record": dm[0], "policy": None, "summary": "More than one DMARC record: receivers ignore DMARC.",
                "fix": "Keep a single v=DMARC1 record."}
    t = _tags(dm[0])
    p = t.get("p", "").lower()
    pct = t.get("pct", "100")
    rua = bool(t.get("rua"))
    if p == "reject":
        state, summary, fix = "good", "DMARC policy reject: forged mail is refused.", ""
    elif p == "quarantine":
        state, summary, fix = "good", "DMARC policy quarantine: forged mail goes to junk.", "Move to p=reject when reports show only your own services."
    elif p == "none":
        state, summary, fix = "warn", "DMARC policy none: forged mail is still delivered (monitoring only).", "Move to p=quarantine, then p=reject, once the reports look clean."
    else:
        state, summary, fix = "bad", "DMARC record has no valid policy (p=).", "Set p=none, quarantine or reject."
    if pct.isdigit() and int(pct) < 100 and p in ("quarantine", "reject"):
        state = "warn"
        summary += f" It applies to {pct}% of mail only."
        fix = (fix + " " if fix else "") + "Remove pct= or set pct=100."
    if not rua:
        summary += " No report address (rua), so nobody sees who sends as this domain."
        if state == "good":
            state = "warn"
        fix = (fix + " " if fix else "") + "Add rua=mailto:<reports address>."
    return {"state": state, "record": dm[0], "policy": p or None, "summary": summary, "fix": fix}


def check_dkim(found: dict[str, str]) -> dict:
    if not found:
        return {"state": "warn", "selectors": [],
                "summary": "No DKIM key found at the usual selectors. Your mail service may use another selector name.",
                "fix": "Turn on DKIM signing in your mail service (Microsoft 365: Defender portal, Email authentication, DKIM) and publish its records."}
    weak = [s for s, rec in found.items() if "p=" in rec.replace(" ", "") and _tags(rec).get("p", "x") == ""]
    if weak:
        return {"state": "warn", "selectors": sorted(found), "summary": f"DKIM selector(s) {', '.join(weak)} are revoked (empty key).",
                "fix": "Remove revoked selectors that are no longer used, and check signing is on."}
    return {"state": "good", "selectors": sorted(found), "summary": f"DKIM keys published ({', '.join(sorted(found))}).", "fix": ""}


def check_mx(records: list[str]) -> dict:
    hosts = sorted({r.split()[-1].rstrip(".").lower() for r in records if r.split()})
    if not hosts:
        return {"state": "info", "hosts": [], "service": None, "summary": "No MX record: this domain does not receive mail.", "fix": ""}
    service = ("Microsoft 365" if any(h.endswith("mail.protection.outlook.com") for h in hosts)
               else "Google Workspace" if any(h.endswith(("google.com", "googlemail.com")) for h in hosts) else None)
    return {"state": "good", "hosts": hosts[:10], "service": service,
            "summary": f"Mail is received by {', '.join(hosts[:3])}{'…' if len(hosts) > 3 else ''}.", "fix": ""}


def check_extras(sts: list[str], tlsrpt: list[str]) -> dict:
    has_sts = any(r.lower().startswith("v=stsv1") for r in sts)
    has_rpt = any(r.lower().startswith("v=tlsrptv1") for r in tlsrpt)
    if has_sts and has_rpt:
        return {"state": "good", "mta_sts": True, "tls_rpt": True, "summary": "MTA-STS and TLS reporting are published: mail to you must use encryption.", "fix": ""}
    return {"state": "info", "mta_sts": has_sts, "tls_rpt": has_rpt,
            "summary": "MTA-STS " + ("published" if has_sts else "not published") + ", TLS reporting " + ("published" if has_rpt else "not published") + ".",
            "fix": "Optional: publish MTA-STS and TLS-RPT so other servers must encrypt mail sent to you."}


def grade(checks: dict) -> str:
    pts = sum(POINTS.get(c.get("state", "info"), 0) for k, c in checks.items() if k != "extras")
    if checks.get("mx", {}).get("hosts") == [] and checks["spf"]["state"] == "good" and checks["dmarc"].get("policy") == "reject":
        return "A"          # a domain that sends no mail, locked down
    return "A" if pts == 0 else "B" if pts == 1 else "C" if pts == 2 else "D" if pts <= 4 else "F"


def check_domain(domain: str, http=None) -> dict:
    r = lambda name, t: resolve(name, t, http)  # noqa: E731
    dkim: dict[str, str] = {}
    for sel in SELECTORS:
        name = f"{sel}._domainkey.{domain}"
        rec = [x for x in r(name, "TXT") if "p=" in x.replace(" ", "")]
        if not rec and r(name, "CNAME"):
            rec = [x for x in r(name, "TXT") if "p=" in x.replace(" ", "")] or ["p=(published through CNAME)"]
        if rec:
            dkim[sel] = rec[0]
    checks = {
        "mx": check_mx(r(domain, "MX")),
        "spf": check_spf(r(domain, "TXT")),
        "dmarc": check_dmarc(r(f"_dmarc.{domain}", "TXT")),
        "dkim": check_dkim(dkim),
        "extras": check_extras(r(f"_mta-sts.{domain}", "TXT"), r(f"_smtp._tls.{domain}", "TXT")),
    }
    return {"domain": domain, "grade": grade(checks), "checks": checks}


def domains_of(db: Session, settings: dict) -> list[str]:
    from .exposure import domains
    doms = domains(settings)
    if not doms:
        from .routers.darkweb import own_domains
        doms = sorted(own_domains(db))
    return [d for d in dict.fromkeys(doms) if DOMAIN_RE.match(d)][:MAX_DOMAINS]


def run(db: Session, name: str, settings: dict, http=None, now: datetime | None = None) -> str:
    doms = domains_of(db, settings)
    if not doms:
        raise providers.ServiceError("no email domain set (and none known from Microsoft 365)")
    results = []
    for d in doms:
        try:
            results.append(check_domain(d, http))
        except providers.ServiceError as e:
            results.append({"domain": d, "grade": None, "error": clean(str(e), 300), "checks": {}})
    now = now or datetime.now(UTC)
    row = ConnectorStatus.find(db, name) or ConnectorStatus(name=name)
    row.detail = {"domains": results, "checked_at": now.isoformat()}
    row.last_attempt = now
    failed = [x for x in results if x.get("error")]
    if len(failed) == len(results):
        row.last_error = failed[0]["error"]
        db.add(row)
        db.commit()
        raise providers.ServiceError(failed[0]["error"])
    row.last_success, row.last_error = now, None
    db.add(row)
    _status(db, name, success=True, count=len(results))
    db.commit()
    bad = sum(1 for x in results if x.get("grade") in ("D", "F"))
    return f"{len(results)} domain(s) checked, {bad} need attention"


def test(creds: dict, settings: dict) -> str:
    got = resolve("example.com", "TXT")
    return f"DNS over HTTPS reachable ({len(got)} TXT record(s) for example.com)"


def summary(db: Session) -> dict:
    from . import integrations as ig
    rows = [r for r in ig.added(db) if r.template == "email_dns"]
    out = []
    for r in rows:
        st = ConnectorStatus.find(db, r.name)
        detail = (st.detail or {}) if st else {}
        out.append({"name": r.name, "enabled": r.enabled, "last_success": st.last_success if st else None,
                    "last_error": st.last_error if st else None, "checked_at": detail.get("checked_at"),
                    "domains": detail.get("domains") or []})
    return {"configured": bool(rows), "integrations": out}
