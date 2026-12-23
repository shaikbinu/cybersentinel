# ruff: noqa: E501  (finding text)
"""Attack Surface: our internet-facing names, found passively. Runs in the cs-intel worker, added on the Integrations
page ("Attack surface (passive)").

Passive only: nothing is ever sent to our own hosts. Names come from public certificate-transparency logs (crt.sh), and
each name is resolved through DNS over HTTPS (cloudflare-dns.com). No port scans, no connections to the hosts, no
banner grabbing. What it shows:
  - every name that has had a public certificate, whether it still resolves and where it points,
  - certificates about to expire (from the logs),
  - names whose CNAME points at a cloud service that no longer exists (possible subdomain takeover),
  - private addresses published in public DNS,
  - remote-access, admin and test names that are visible to anyone.

Results are kept in core.connector_status under the integration's name (detail.domains), replaced on every check.
"""

import ipaddress
import json
import re
import urllib.parse
from datetime import UTC, datetime, timedelta

from sqlalchemy.orm import Session

from . import emailsec, providers
from .feeds import _status, clean
from .models import ConnectorStatus

CRT = "https://crt.sh/"
MAX_NAMES = 300            # resolved per domain and run
MAX_BYTES = 16 * 1024 * 1024
EXPIRY_WARN = timedelta(days=21)
EXPIRY_HIGH = timedelta(days=7)
# CNAME targets that can be claimed by someone else once the resource behind them is deleted.
TAKEOVER = ("azurewebsites.net", "cloudapp.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net",
            "azureedge.net", "azurefd.net", "herokuapp.com", "github.io", "s3.amazonaws.com", "s3-website",
            "elasticbeanstalk.com", "cloudfront.net", "netlify.app", "pantheonsite.io", "ghost.io", "zendesk.com",
            "myshopify.com", "wpengine.com", "fastly.net", "surge.sh", "bitbucket.io", "readme.io", "helpscoutdocs.com")
EXPOSED = {"remote access": ("vpn", "remote", "rdp", "rdweb", "citrix", "gateway", "sslvpn", "anyconnect", "workspace"),
           "admin portal": ("admin", "portal", "manage", "cpanel", "webmin", "phpmyadmin", "jenkins", "grafana", "kibana"),
           "test or staging": ("dev", "test", "uat", "staging", "stage", "qa", "demo", "beta", "old", "backup")}
WORD_RE = re.compile(r"[a-z0-9]+")


def _domain_ok(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def ct_names(domain: str, http=None, now: datetime | None = None) -> dict[str, dict]:
    """Names under the domain from certificate-transparency logs (unexpired certificates), with the latest expiry."""
    http = http or providers.http
    now = now or datetime.now(UTC)
    q = urllib.parse.urlencode({"q": f"%.{domain}", "output": "json", "exclude": "expired"})
    status, data = http("GET", f"{CRT}?{q}", headers={"Accept": "application/json"}, max_bytes=MAX_BYTES)
    if status != 200:
        raise providers.ServiceError(f"crt.sh answered {status} (it is often busy: the next run tries again)")
    try:
        rows = json.loads(data or b"[]")
    except ValueError:
        raise providers.ServiceError("crt.sh sent an answer that is not JSON") from None
    out: dict[str, dict] = {}
    for r in rows if isinstance(rows, list) else []:
        if not isinstance(r, dict):
            continue
        try:
            until = datetime.fromisoformat(str(r.get("not_after"))).replace(tzinfo=UTC)
        except ValueError:
            continue
        if until < now:
            continue
        issuer = clean(_issuer(str(r.get("issuer_name") or "")), 120)
        for raw in str(r.get("name_value") or "").lower().split("\n"):
            name = raw.strip().lstrip("*.").rstrip(".")
            if not name or not _domain_ok(name, domain) or not emailsec.DOMAIN_RE.match(name):
                continue
            cur = out.get(name)
            if cur is None or until > cur["expires"]:
                out[name] = {"expires": until, "issuer": issuer, "wildcard": raw.strip().startswith("*.")}
    out.setdefault(domain, {"expires": None, "issuer": None, "wildcard": False})
    return out


def _issuer(dn: str) -> str:
    m = re.search(r"O=([^,]+)", dn) or re.search(r"CN=([^,]+)", dn)
    return m.group(1).strip().strip('"') if m else dn


INTERNAL = tuple(ipaddress.ip_network(n) for n in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16"))


def _private(ip: str) -> bool:
    """An internal address (RFC 1918, carrier-grade NAT, loopback, link-local). Python's is_private also counts the
    documentation ranges, which are not internal networks."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and any(a in n for n in INTERNAL)


def _exposure(name: str, domain: str) -> str | None:
    words = set(WORD_RE.findall(name[: -len(domain)] if name != domain else ""))
    for label, keys in EXPOSED.items():
        if words & set(keys):
            return label
    return None


def check_host(name: str, cert: dict, domain: str, http=None, now: datetime | None = None) -> dict:
    now = now or datetime.now(UTC)
    cname = emailsec.resolve(name, "CNAME", http)
    ips = emailsec.resolve(name, "A", http)
    target = cname[0].rstrip(".").lower() if cname else None
    host = {"name": name, "ips": ips[:8], "cname": target, "resolves": bool(ips),
            "expires": cert["expires"].isoformat() if cert.get("expires") else None, "issuer": cert.get("issuer"),
            "exposure": _exposure(name, domain), "issues": []}
    if target and not ips and any(target.endswith(t) or t in target for t in TAKEOVER):
        host["issues"].append({"code": "AS-01", "severity": "high",
                               "title": f"{name} points to {target}, which no longer exists: someone could claim it and serve content on your name (subdomain takeover)",
                               "steps": "Delete the DNS record if the service is gone, or recreate the resource in your own account."})
    private = [ip for ip in ips if _private(ip)]
    if private:
        host["issues"].append({"code": "AS-03", "severity": "low",
                               "title": f"{name} publishes an internal address in public DNS ({', '.join(private[:3])})",
                               "steps": "Move internal names to internal DNS only: they map your network for anyone."})
    exp = cert.get("expires")
    if exp is not None and ips and exp - now <= EXPIRY_WARN:
        days = max(0, (exp - now).days)
        host["issues"].append({"code": "AS-02", "severity": "high" if exp - now <= EXPIRY_HIGH else "medium",
                               "title": f"Certificate for {name} expires in {days} day(s) ({exp:%d %b %Y}) and no newer one is in the public logs",
                               "steps": "Renew the certificate now (or check automatic renewal) before browsers and mail start refusing it."})
    if host["exposure"] and ips:
        host["issues"].append({"code": "AS-04", "severity": "low" if host["exposure"] != "test or staging" else "medium",
                               "title": f"{name} ({host['exposure']}) is published on the internet",
                               "steps": "Make sure it needs to be public; if so, require MFA and keep it patched. Test systems should not be public."})
    return host


def check_domain(domain: str, http=None, now: datetime | None = None) -> dict:
    names = ct_names(domain, http, now)
    order = sorted(names, key=lambda n: (n != domain, n.count("."), n))
    hosts, errors = [], 0
    for n in order[:MAX_NAMES]:
        try:
            hosts.append(check_host(n, names[n], domain, http, now))
        except providers.ServiceError:
            errors += 1
    return {"domain": domain, "names": len(names), "checked": len(hosts), "lookup_errors": errors,
            "skipped": max(0, len(names) - MAX_NAMES), "hosts": hosts}


def run(db: Session, name: str, settings: dict, http=None, now: datetime | None = None) -> str:
    doms = emailsec.domains_of(db, settings)
    if not doms:
        raise providers.ServiceError("no domain set (and none known from Microsoft 365)")
    now = now or datetime.now(UTC)
    results = []
    for d in doms:
        try:
            results.append(check_domain(d, http, now))
        except providers.ServiceError as e:
            results.append({"domain": d, "error": clean(str(e), 300), "hosts": []})
    row = ConnectorStatus.find(db, name) or ConnectorStatus(name=name)
    old = (row.detail or {}).get("domains") or []
    # crt.sh is often busy: keep the last good result of a domain that failed this time
    keep = {x["domain"]: x for x in old if not x.get("error")}
    merged = [dict(keep[x["domain"]], stale_error=x["error"]) if x.get("error") and x["domain"] in keep else x
              for x in results]
    row.detail = {"domains": merged, "checked_at": now.isoformat()}
    row.last_attempt = now
    failed = [x for x in results if x.get("error")]
    if len(failed) == len(results):
        row.last_error = failed[0]["error"]
        db.add(row)
        db.commit()
        raise providers.ServiceError(failed[0]["error"])
    row.last_success, row.last_error = now, None
    db.add(row)
    _status(db, name, success=True, count=sum(len(x["hosts"]) for x in merged))
    db.commit()
    issues = sum(len(h["issues"]) for x in merged for h in x["hosts"])
    return f"{sum(len(x['hosts']) for x in merged)} name(s) on {len(merged)} domain(s), {issues} issue(s)"


def test(creds: dict, settings: dict) -> str:
    got = emailsec.resolve("example.com", "A")
    status, _ = providers.http("GET", f"{CRT}?{urllib.parse.urlencode({'q': 'example.com', 'output': 'json'})}",
                               headers={"Accept": "application/json"}, max_bytes=MAX_BYTES)
    if status != 200:
        raise providers.ServiceError(f"crt.sh answered {status}")
    return f"crt.sh and DNS over HTTPS reachable ({len(got)} address(es) for example.com)"


def summary(db: Session) -> dict:
    from . import integrations as ig
    rows = [r for r in ig.added(db) if r.template == "attack_surface"]
    out = []
    for r in rows:
        st = ConnectorStatus.find(db, r.name)
        detail = (st.detail or {}) if st else {}
        out.append({"name": r.name, "enabled": r.enabled, "last_success": st.last_success if st else None,
                    "last_error": st.last_error if st else None, "checked_at": detail.get("checked_at"),
                    "domains": detail.get("domains") or []})
    return {"configured": bool(rows), "integrations": out}


def findings(db: Session) -> list[dict]:
    """AS- findings for the Alerts page (posture): takeover risks, expiring certificates and the rest, grouped."""
    out, low = [], []
    for i in summary(db)["integrations"]:
        if not i["enabled"]:
            continue
        for d in i["domains"]:
            for h in d.get("hosts") or []:
                for f in h.get("issues") or []:
                    item = {"code": f["code"], "severity": f["severity"], "category": "Network",
                            "source": "Attack surface", "subject": h["name"], "title": f["title"],
                            "steps": f.get("steps"), "seen": i["checked_at"], "link": "/attack-surface"}
                    (low if f["severity"] == "low" else out).append(item)
    if low:
        out.append({"code": "AS-04", "severity": "low", "category": "Network", "source": "Attack surface",
                    "subject": f"{len(low)} name(s)", "title": f"{len(low)} low-risk exposure(s) on the internet (remote access, admin names, internal addresses in public DNS)",
                    "steps": "Review them on the Attack Surface page.", "seen": low[0]["seen"], "link": "/attack-surface"})
    return out
