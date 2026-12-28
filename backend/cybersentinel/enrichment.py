"""Enrichment of the evidence pack: what Cyber Sentinel already knows about the things an incident names.

The facts of the pack say what happened. Enrichment says what is known about who and what was involved:

  - reputation   every public address, domain and file hash in the incident: is it on a known-bad list (MISP,
                 abuse.ch, Spamhaus), and what did the reputation services answer (lookups.py);
  - device       the computers: their Wazuh and SentinelOne agents, and their open vulnerabilities, with the ones
                 that are exploited in the wild (CISA KEV);
  - prevalence   the rules that fired: on how many computers in 30 days, and whether they were ever seen before;
  - backup       the computers' last backup result (Veeam), and deletions or protection changes near the incident.

Everything is read from the database when the pack is asked for. Nothing is sent anywhere and nothing is stored:
reputation services are asked by lookups.py (automatically for new incidents when a service is set to), not here.
Each part reports collected, nothing, not_connected or failed, like the collectors of the pack. Each item has a
subject, the statement in plain words and a weight (points to an attack, points away from one, or neither).
"""

from collections import Counter
from contextlib import suppress
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from . import backup, lookups
from . import integrations as ig
from .db import scope_of, set_scope
from .models import Alert, Endpoint, Incident, Indicator, Kev, Vulnerability

PARTS = {"reputation": "Reputation of addresses, domains and files", "device": "The computers involved",
         "prevalence": "How common these alerts are", "backup": "Backups of the computers involved"}
MAX_HOSTS = 5
MAX_RULES = 5
PREVALENCE = timedelta(days=30)
COMMON_AT = 5                       # a rule seen on this many computers is ordinary here
NEAR = timedelta(hours=24)
AGENT_SOURCES = {"wazuh": "Wazuh", "sentinelone": "SentinelOne"}
_UP = {"active", "connected", "online"}


def _part(key: str, status: str, items: list[dict] | None = None, note: str | None = None) -> dict:
    return {"key": key, "name": PARTS[key], "status": status, "note": note, "items": items or []}


def _item(subject: str, text: str, weight: str = "neutral", ref: str | None = None, tag: str | None = None) -> dict:
    """tag names what the item states, for the score engine: listed, malicious, suspicious, clean, no_agent,
    agent_down, exploited, new_rule, common_rule, tamper."""
    return {"subject": subject[:200], "text": text[:600], "weight": weight, "ref": ref, "tag": tag}


def _short(name: str) -> str:
    return name.split(".")[0].lower()


def _when(ts: datetime | None) -> str:
    return ts.strftime("%Y-%m-%d %H:%M UTC") if ts else "never"


def hosts(inc: Incident, alerts: list[Alert]) -> dict[str, str]:
    """The computers the incident names: short lower-case name -> the name as written."""
    from .evidence import _host_like
    found: dict[str, str] = {}
    names = [a.agent_name for a in alerts if a.source in AGENT_SOURCES] + [inc.agent_name]
    for n, _ in Counter(n for n in names if _host_like(n)).most_common():
        found.setdefault(_short(n), n)
    return dict(list(found.items())[:MAX_HOSTS])


def by_address(db: Session, inc: Incident, alerts: list[Alert], now: datetime, cache: dict | None = None) -> dict:
    """The computers behind the internal addresses the incident names (a firewall alert names an address, not a
    computer): short name -> (name as written, address). Resolved from the agents' own records (who.Directory),
    read once per client and pass."""
    from .evidence import _host_like
    from .incidents import _private
    from .who import Directory
    ips = [v for v in dict.fromkeys([inc.src_ip, *(a.src_ip for a in alerts)]) if v and _private(v)][:20]
    if not ips:
        return {}
    key = ("who", inc.customer_id)
    directory = (cache or {}).get(key) or Directory.load(db, now)
    if cache is not None:
        cache[key] = directory
    found: dict[str, tuple[str, str]] = {}
    for ip in ips:
        h = directory.get(ip)
        if h.dns_server or not h.agents:        # a DNS server relays everyone's lookups: it is not the computer
            continue
        for n in sorted(h.names):
            if _host_like(n):
                found.setdefault(_short(n), (n, ip))
    return found


# --- reputation ---------------------------------------------------------------------------------------------------

def reputation(db: Session, inc: Incident) -> dict:
    from .intel import Matcher
    found = lookups.observables(db, inc.id)
    if not found:
        return _part("reputation", "nothing",
                     note="No public address, domain or file hash is named in this incident's alerts.")
    labels = {r.name: r.label or ig.BY_NAME[r.template].label for r in ig.added(db) if r.template in ig.BY_NAME}
    matcher = Matcher.load(db)
    asked = any(lookups.providers(db, k) for k in lookups.KINDS)
    items = []
    for kind, value in found:
        if kind == "ip":
            listed = matcher.match(value)
        else:
            listed = db.execute(select(Indicator).where(Indicator.kind == kind, Indicator.value == value)
                                .limit(1)).scalar_one_or_none()
        rep = lookups.reputation(lookups.latest(db, kind, value), labels)
        said, weight, tag = [], "neutral", None
        if listed:
            about = f" ({listed.description})" if listed.description else ""
            said.append(f"on the known-bad list {matcher.names.get(listed.source, listed.source)}{about}")
            weight, tag = "for", "listed"
        else:
            said.append("on no known-bad list held here")
        if rep["malicious"]:
            said.append(f"malicious per {', '.join(rep['malicious'])} "
                        f"({len(rep['malicious'])} of {rep['sources']} services)")
            weight, tag = "for", tag or "malicious"
        elif rep["suspicious"]:
            said.append(f"suspicious per {', '.join(rep['suspicious'])} ({rep['sources']} services asked)")
            weight, tag = "for", tag or "suspicious"
        elif rep["sources"]:
            said.append(f"no reputation service calls it malicious ({rep['sources']} asked)")
            if not listed and rep["sources"] >= 2:
                weight, tag = "against", "clean"
        elif rep["pending"]:
            said.append("reputation lookup queued")
        elif asked:
            said.append("not looked up at a reputation service yet")
        items.append(_item(value, "; ".join(said), weight, f"{kind}:{value}", tag))
    note = None if asked else "No reputation service is switched on (Integrations page): known-bad lists only."
    return _part("reputation", "collected", items, note)


# --- device -------------------------------------------------------------------------------------------------------

def _agents(db: Session, names: dict[str, str]) -> dict[str, list[Endpoint]]:
    short = func.lower(func.split_part(Endpoint.name, ".", 1))
    rows = db.execute(select(Endpoint).where(short.in_(sorted(names)), Endpoint.source.in_(sorted(AGENT_SOURCES)))
                      .order_by(Endpoint.source, Endpoint.external_id)).scalars()
    out: dict[str, list[Endpoint]] = {}
    for e in rows:
        out.setdefault(_short(e.name), []).append(e)
    return out


def _vulnerabilities(db: Session, names: dict[str, str]) -> dict[str, dict]:
    short = func.lower(func.split_part(Vulnerability.host, ".", 1))
    out: dict[str, dict] = {}
    for host, severity, n in db.execute(select(short, Vulnerability.severity, func.count())
                                        .where(short.in_(sorted(names))).group_by(short, Vulnerability.severity)):
        out.setdefault(host, {"counts": {}, "kev": [], "ransomware": 0})["counts"][severity] = n
    for host, cve, ransomware in db.execute(select(short, Vulnerability.cve, Kev.ransomware)
                                            .join(Kev, Kev.cve == Vulnerability.cve)
                                            .where(short.in_(sorted(names))).distinct().order_by(Vulnerability.cve)):
        v = out.setdefault(host, {"counts": {}, "kev": [], "ransomware": 0})
        v["kev"].append(cve)
        v["ransomware"] += bool(ransomware)
    return out


def device(db: Session, names: dict[str, str], addresses: dict[str, str] | None = None) -> dict:
    """addresses: short name -> the internal address that led to the computer, when the incident named only that."""
    if not names:
        return _part("device", "nothing", note="No computer is named in this incident, and no agent reports "
                                               "from the internal addresses in it.")
    agents, vulns = _agents(db, names), _vulnerabilities(db, names)
    items = []
    for key, name in names.items():
        mine = agents.get(key) or []
        if (addresses or {}).get(key):
            items.append(_item(name, f"The incident names the address {addresses[key]}: the agents' records of the "
                                     "last 14 days give it to this computer (addresses can change).",
                               ref=f"address:{addresses[key]}"))
        if not mine:
            items.append(_item(name, "No Wazuh or SentinelOne agent is known under this name: nothing on the "
                                     "computer itself reports to Cyber Sentinel.", ref=f"host:{key}", tag="no_agent"))
        for e in mine:
            label = AGENT_SOURCES[e.source]
            mode = (e.details or {}).get("mode")
            text = (f"{label} agent {e.status}" + (f", mode {mode}" if mode else "")
                    + (f", {e.os}" if e.os else "") + (f", address {e.ip}" if e.ip else "")
                    + f", last seen {_when(e.last_seen)}")
            down = str(e.status).lower() not in _UP
            if down:
                text += ". The agent is not connected: what happened on this computer since is not recorded"
            items.append(_item(name, text, ref=f"{e.source}:{e.external_id}", tag="agent_down" if down else None))
        v = vulns.get(key)
        if v:
            counts = ", ".join(f"{v['counts'][s]} {s}" for s in ("critical", "high", "medium", "low")
                               if v["counts"].get(s))
            text = f"Open vulnerabilities: {counts or 'none rated'}"
            if v["kev"]:
                more = f" and {len(v['kev']) - 5} more" if len(v["kev"]) > 5 else ""
                text += (f". Exploited in the wild (CISA KEV): {len(v['kev'])} ({', '.join(v['kev'][:5])}{more})"
                         + (f"; {v['ransomware']} used by ransomware" if v["ransomware"] else ""))
            items.append(_item(name, text, "for" if v["kev"] else "neutral", f"vulnerabilities:{key}",
                               "exploited" if v["kev"] else None))
    return _part("device", "collected", items)


# --- prevalence ---------------------------------------------------------------------------------------------------

def prevalence(db: Session, inc: Incident, alerts: list[Alert], now: datetime) -> dict:
    rules = Counter((a.source, a.rule_id) for a in alerts if a.rule_id)
    if not rules:
        return _part("prevalence", "nothing", note="This incident has no alerts with a rule to compare.")
    described = {(a.source, a.rule_id): a.rule_description for a in alerts}
    since = now - PREVALENCE
    items = []
    for (source, rule_id), _ in rules.most_common(MAX_RULES):
        mine = (Alert.source == source, Alert.rule_id == rule_id, Alert.ts >= since)
        total, computers = db.execute(select(func.count(), func.count(func.distinct(Alert.agent_name)))
                                      .where(*mine)).one()
        before = db.execute(select(func.count()).where(*mine, Alert.ts < inc.first_seen - timedelta(hours=1))
                            ).scalar_one()
        text = f"{total} alert(s)" + (f" on {computers} computer(s)" if computers else "") + " in 30 days"
        weight, tag = "neutral", None
        if not before:
            text += "; not seen in the 30 days before this incident"
            weight, tag = "for", "new_rule"
        elif computers >= COMMON_AT:
            text += f"; seen {before} time(s) before this incident and common across computers"
            weight, tag = "against", "common_rule"
        else:
            text += f"; seen {before} time(s) before this incident"
        subject = f"{described.get((source, rule_id)) or 'Rule'} ({source} rule {rule_id})"
        items.append(_item(subject, text, weight, f"rule:{source}:{rule_id}", tag))
    return _part("prevalence", "collected", items)


# --- backup -------------------------------------------------------------------------------------------------------

def backups(db: Session, inc: Incident, names: dict[str, str], now: datetime, cache: dict | None = None) -> dict:
    """cache: one pass over many incidents reads each customer's backup summary once."""
    cache = cache if cache is not None else {}
    key = ("backup", inc.customer_id)
    if key not in cache:
        cache[key] = backup.summary(db, now, backup.FINDING_DAYS) if backup.receiving(db) else None
    s = cache[key]
    if s is None:
        return _part("backup", "not_connected", note="No Veeam events are received for this client.")
    machines = {_short(m["name"]): m for m in s["machines"]}
    items = []
    for key, name in names.items():
        m = machines.get(key)
        if m is None:
            items.append(_item(name, f"No backup result under this name in {backup.FINDING_DAYS} days.",
                               ref=f"backup:{key}"))
            continue
        text = f"Last backup {m['last_result']} at {_when(m['last_run'])}"
        if m["last_result"] == "failed":
            text += f"; last successful backup {_when(m['last_success'])}"
        items.append(_item(name, text, ref=f"backup:{key}"))
    near = [e for e in s["tamper"] if e["class"] == "tamper"
            and inc.first_seen - NEAR <= e["ts"] <= inc.last_seen + NEAR]
    if near:
        what = ", ".join(f"{label.lower()} ({n})" for label, n in Counter(e["label"] for e in near).most_common(4))
        who = sorted({e["user"] for e in near if e["user"]})
        items.append(_item("Backup server", f"{len(near)} deletion(s) or protection change(s) on the backup server "
                           f"within 24 hours of this incident: {what}" + (f"; by {', '.join(who[:3])}" if who else ""),
                           "for", "backup:tamper", "tamper"))
    if not items:
        return _part("backup", "nothing", note="No computer is named in this incident, and nothing was deleted or "
                                               "switched off on the backup server near it.")
    return _part("backup", "collected", items)


# --- all parts ----------------------------------------------------------------------------------------------------

def enrich(db: Session, inc: Incident, alerts: list[Alert], now: datetime, cache: dict | None = None) -> list[dict]:
    """Every part for one incident. A part that fails says so and does not stop the others. A session that works
    for the whole platform reads as the incident's customer here, so one client's computers are never described
    with another client's agents, vulnerabilities or backups."""
    names = hosts(inc, alerts)
    addresses: dict[str, str] = {}
    parts = (("reputation", lambda: reputation(db, inc)), ("device", lambda: device(db, names, addresses)),
             ("prevalence", lambda: prevalence(db, inc, alerts, now)),
             ("backup", lambda: backups(db, inc, names, now, cache)))
    whole_platform = scope_of(db) is None
    if whole_platform:
        set_scope(db, inc.customer_id)
    out = []
    try:
        # If this lookup fails, the computers the incident names itself are still described.
        with suppress(SQLAlchemyError, ValueError, TypeError, KeyError, AttributeError), db.begin_nested():
            for key, (name, ip) in by_address(db, inc, alerts, now, cache).items():
                if key not in names and len(names) < MAX_HOSTS:
                    names[key], addresses[key] = name, ip
        for key, read in parts:
            try:
                with db.begin_nested():
                    out.append(read())
            except (SQLAlchemyError, ValueError, TypeError, KeyError, AttributeError) as exc:
                out.append(_part(key, "failed", note=f"{type(exc).__name__}: {exc}"[:300]))
    finally:
        if whole_platform:
            set_scope(db, None)
    return out
