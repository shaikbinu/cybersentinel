"""Indicator lookups (enrichment): ask VirusTotal, AlienVault OTX, AbuseIPDB or abuse.ch about one IP address,
domain or file hash, on an analyst's click or automatically for new incidents.

What leaves the deployment is the indicator value and nothing else: no log lines, host names, user names or
incident text. Internal addresses and internal domain names are refused before anything is queued. The API queues
a lookup; the cs-intel worker (the only container the egress proxy lets out, to approved hosts) performs it within
each service's rate limit; results are cached for 24 hours and every lookup is audited.
"""

import ipaddress
import re
from datetime import UTC, datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import integrations as ig
from .config import get_settings
from .models import Alert, Incident, IncidentAlert, Lookup

CACHE = timedelta(hours=24)
KINDS = ("ip", "domain", "sha256", "md5")
_HEX = {64: "sha256", 32: "md5"}
_DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9-_]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_LOCAL_SUFFIXES = (".local", ".lan", ".internal", ".intranet", ".corp", ".home", ".localdomain", ".arpa", ".test",
                   ".example", ".invalid", ".localhost")
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::/8", "fc00::/7", "fe80::/10", "ff00::/8")]


class NotAllowed(ValueError):
    """The value is not a public indicator, so it is never sent anywhere."""


def classify(value: str) -> tuple[str, str]:
    """(kind, normalised value) for a public IP address, a domain or a file hash; NotAllowed otherwise."""
    v = (value or "").strip().lower().rstrip(".")
    if not v or len(v) > 253:
        raise NotAllowed("Enter an IP address, a domain or a SHA-256 or MD5 hash")
    try:
        ip = ipaddress.ip_address(v)
    except ValueError:
        ip = None
    if ip is not None:
        if any(ip.version == n.version and ip in n for n in _INTERNAL_NETS):
            raise NotAllowed("Internal and reserved addresses are never sent to an outside service")
        return "ip", str(ip)
    if len(v) in _HEX and all(c in "0123456789abcdef" for c in v):
        return _HEX[len(v)], v
    if _DOMAIN.match(v):
        internal = [d.strip().lower().lstrip(".") for d in get_settings().internal_domains.split(",") if d.strip()]
        if v.endswith(_LOCAL_SUFFIXES) or any(v == d or v.endswith("." + d) for d in internal):
            raise NotAllowed("Internal domain names are never sent to an outside service")
        return "domain", v
    raise NotAllowed("Enter an IP address, a domain or a SHA-256 or MD5 hash")


AUTO_RETRY = timedelta(hours=6)   # an automatic lookup that failed or hit a limit is not queued again sooner


def providers(db: Session, kind: str, auto: bool = False, high: bool = False) -> list[tuple[str, ig.Kind]]:
    """Switched-on services that can look up this kind, with lookups turned on; auto: only those set to look up new
    incidents automatically, or (high=True) high and critical incidents."""
    out = []
    for r in ig.added(db):
        k = ig.BY_NAME.get(r.template or "")
        if not k or kind not in k.lookup_kinds or not r.enabled:
            continue
        st = ig.settings(db, r.name)
        if st.get("lookups") and (not auto or st.get("auto_lookup") or (high and st.get("auto_lookup_high"))):
            out.append((r.name, k))
    return out


def latest(db: Session, kind: str, value: str) -> list[Lookup]:
    rows = db.execute(select(Lookup).where(Lookup.kind == kind, Lookup.value == value)
                      .order_by(Lookup.requested_at.desc()).limit(50)).scalars()
    seen: dict[str, Lookup] = {}
    for r in rows:
        seen.setdefault(r.provider, r)
    return list(seen.values())


def request(db: Session, value: str, by: str, incident_id: int | None = None,
            auto: bool = False, high: bool = False) -> tuple[list[Lookup], list[Lookup]]:
    """Queue a lookup at each service, reusing a result younger than 24 hours or one already waiting (automatic
    lookups also wait AUTO_RETRY after a failed or limited one). Returns (current rows for every service, the rows
    queued now)."""
    kind, value = classify(value)
    now = datetime.now(UTC)
    current = {r.provider: r for r in latest(db, kind, value)}
    out, new = [], []
    for name, _k in providers(db, kind, auto, high):
        r = current.get(name)
        fresh = r is not None and (r.status == "pending"
                                   or (r.status == "ok" and r.done_at is not None and now - r.done_at < CACHE)
                                   or (auto and r.requested_at is not None and now - r.requested_at < AUTO_RETRY))
        if not fresh:
            r = Lookup(provider=name, kind=kind, value=value, status="pending", trigger="auto" if auto else "user",
                       incident_id=incident_id, requested_by=by, requested_at=now, details={})
            db.add(r)
            new.append(r)
        out.append(r)
    db.flush()
    return out, new


def used(db: Session, provider: str, since: datetime) -> int:
    return db.execute(select(func.count()).select_from(Lookup).where(
        Lookup.provider == provider, Lookup.done_at >= since, Lookup.status.in_(("ok", "error")))).scalar_one()


def out(r: Lookup, label: str | None = None) -> dict:
    return {"id": r.id, "provider": r.provider, "provider_label": label or r.provider, "kind": r.kind,
            "value": r.value, "status": r.status, "verdict": r.verdict, "summary": r.summary, "link": r.link,
            "requested_at": r.requested_at, "done_at": r.done_at, "trigger": r.trigger}


def _site(url) -> str | None:
    """The host name in a URL, or None."""
    if not isinstance(url, str) or not url.strip():
        return None
    try:
        return urlsplit(url if "://" in url else f"//{url}").hostname
    except ValueError:
        return None


def observables(db: Session, incident_id: int) -> list[tuple[str, str]]:
    """Public indicators in an incident's alerts: source and destination addresses, visited sites and file hashes
    (Wazuh file integrity). Internal addresses and names are left out by classify."""
    alerts = db.execute(select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                        .where(IncidentAlert.incident_id == incident_id).order_by(Alert.ts.desc()).limit(200)).scalars()
    inc = db.get(Incident, incident_id)
    found: dict[tuple[str, str], None] = {}
    candidates = [inc.src_ip] if inc and inc.src_ip else []
    for a in alerts:
        candidates.append(a.src_ip)
        sc = (a.raw or {}).get("syscheck") or {}
        candidates += [sc.get("sha256_after"), sc.get("md5_after")]
        # Where the traffic went: Wazuh keeps the device's fields under "data", the firewall connectors keep them
        # at the top. A visited site is named by its host name or its URL.
        raw = a.raw if isinstance(a.raw, dict) else {}
        data = raw.get("data") if isinstance(raw.get("data"), dict) else {}
        for d in (data, raw):
            candidates += [d.get("dstip"), d.get("dst_ip"), d.get("hostname"), _site(d.get("url"))]
    for c in candidates:
        if not c or not isinstance(c, str):
            continue
        try:
            found.setdefault(classify(c), None)
        except NotAllowed:
            continue
        if len(found) >= 20:
            break
    return list(found)


RAISE_AT = 2   # services that must call an indicator malicious before an incident's severity is raised


def reputation(rows: list[Lookup], labels: dict[str, str]) -> dict:
    """Combined verdict of the latest finished lookups of one indicator."""
    done = [r for r in rows if r.status == "ok"]
    bad = sorted(labels.get(r.provider, r.provider) for r in done if r.verdict == "malicious")
    sus = sorted(labels.get(r.provider, r.provider) for r in done if r.verdict == "suspicious")
    verdict = "malicious" if bad else "suspicious" if sus else "clean" if done else "unknown"
    return {"verdict": verdict, "malicious": bad, "suspicious": sus, "sources": len(done),
            "pending": sum(r.status == "pending" for r in rows)}


def apply_reputation(db: Session, kind: str, value: str, labels: dict[str, str]) -> list[int]:
    """Once every service has answered, record the combined verdict on the related open incidents (timeline note)
    and raise the severity to at least high when RAISE_AT or more services say malicious. Never lowers a severity,
    closes an incident or takes any action. Returns the incidents changed."""
    from . import audit, incidents
    from .models import IncidentNote
    rows = latest(db, kind, value)
    rep = reputation(rows, labels)
    if rep["pending"] or not rep["sources"]:
        return []
    ids = {r.incident_id for r in db.execute(select(Lookup).where(Lookup.kind == kind, Lookup.value == value,
                                                                   Lookup.incident_id.is_not(None))).scalars()}
    if kind == "ip":
        ids |= set(db.execute(select(Incident.id).where(Incident.src_ip == value)).scalars())
    if rep["malicious"]:
        text = (f"Reputation: {value} is malicious per {', '.join(rep['malicious'])} "
                f"({len(rep['malicious'])} of {rep['sources']} sources)")
    elif rep["suspicious"]:
        text = f"Reputation: {value} is suspicious per {', '.join(rep['suspicious'])} ({rep['sources']} sources)"
    else:
        text = f"Reputation: no service lists {value} as malicious ({rep['sources']} sources)"
    changed = []
    now = datetime.now(UTC)
    for inc in db.execute(select(Incident).where(Incident.id.in_(ids), Incident.status.in_(incidents.OPEN))).scalars():
        seen = db.execute(select(IncidentNote.id).where(IncidentNote.incident_id == inc.id,
                                                        IncidentNote.text == text)).first()
        if seen:
            continue
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now, text=text))
        if len(rep["malicious"]) >= RAISE_AT and incidents.SEVERITY_RANK.get(inc.severity, 0) < 3:
            old, inc.severity, inc.updated_at = inc.severity, "high", now
            db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now,
                                text=f"Severity raised from {old} to high: {len(rep['malicious'])} reputation "
                                     f"services call {value} malicious. Verify before acting."))
            audit.record(db, "incident.severity_raised", actor="system", object_type="incident",
                         object_id=str(inc.id), details={"from": old, "to": "high", "indicator": value,
                                                         "malicious_per": rep["malicious"]})
        changed.append(inc.id)
    db.commit()
    return changed
