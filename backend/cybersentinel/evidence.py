"""The evidence pack of one incident: dated facts from every collector, in one list. Read-only on every system.

An incident used to show its own alerts only. The pack puts next to them what else was recorded, so the analyst (and
later the score engine and the review) reads one timeline. Each fact has a time, the collector it came from, a kind
(process, file, registry, logon, network, account, other), the computer, the fact in plain words, a weight (points to
an attack, points away from one, or neither) and a reference back to the record it was read from.

Collectors so far:
  - alerts        the incident's own alerts, read live from the database (alert_facts.py describes each event);
  - wazuh_events  what Wazuh stored about the same computers from 30 minutes before the first alert to 30 minutes
                  after the last (6 hours at most), at level 3 and above. Cyber Sentinel copies alerts from a higher
                  level only, so these are the events around the alert that never became an alert here. Only the
                  Wazuh connector may reach Wazuh, so it collects them (collect_due, called on every pass) and stores
                  them; the API only reads what is stored. At most 300 events, the highest levels first.

Next to the facts the pack carries the enrichment (enrichment.py): what is known about the addresses, files,
computers and rules the incident names: reputation, agents and vulnerabilities, prevalence, backups.

Every collector reports one of: collected, nothing (it looked and found nothing), not_connected, failed, pending
(queued) or idle (not asked for). "No events" is therefore never confused with "nobody looked".

The process tree is built from the facts that are program starts (Sysmon event 1, Windows event 4688): which program
started which, on which computer.
"""

import json
import urllib.parse
from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import and_, delete, exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from . import alert_facts
from .models import Alert, ConnectorStatus, Endpoint, EvidenceRun, Incident, IncidentAlert, IncidentEvidence

ALERTS, WAZUH = "alerts", "wazuh_events"
COLLECTORS = {ALERTS: "Alerts of this incident", WAZUH: "Wazuh events around the alert"}
BEFORE = AFTER = timedelta(minutes=30)
MAX_SPAN = timedelta(hours=6)
MIN_LEVEL = 3                       # Wazuh stores alerts from level 3 by default
MAX_EVENTS = 300
MAX_AGENTS = 5
MAX_OWN = 200
MAX_NODES = 150
AUTO_AGE = timedelta(hours=48)      # open incidents this recent are collected without being asked
AGAIN_AFTER = timedelta(minutes=10)
RETRY_AFTER = timedelta(minutes=30)  # a failed collection is tried again, while the incident is open and recent
PER_PASS = 3
NETWORK_SOURCES = {"fortigate", "paloalto", "clear_ndr"}
_DETAILS = ("source", "level", "rule_id", "event", "fields", "checks", "message", "proc", "src_ip")


def _kinds(kind: str, ids: str) -> dict[str, str]:
    return dict.fromkeys(ids.split(), kind)


_SYSMON_KIND = {**_kinds("process", "1 5 6 7 8 10 25"), **_kinds("file", "2 11 15 23 26"),
                **_kinds("registry", "12 13 14"), **_kinds("network", "3 17 18 22")}
_WINDOWS_KIND = {**_kinds("process", "4688"), **_kinds("logon", "4624 4625 4634 4648 4672 4768 4769 4771 4776 4740"),
                 **_kinds("account", "4720 4722 4723 4724 4725 4726 4728 4732 4738 4756"),
                 **_kinds("other", "1102 4697 4698 7045")}
_LOGON_GROUPS = {"authentication_success", "authentication_failed", "authentication_failures", "invalid_login",
                 "brute_force", "signin"}


def kind_of(a: Alert) -> str:
    _, system = alert_facts._win(a)
    eid = str(system.get("eventID") or "").strip()
    table = _SYSMON_KIND if alert_facts._is_sysmon(system) else _WINDOWS_KIND
    if eid in table:
        return table[eid]
    groups = set(a.rule_groups or [])
    if a.source in NETWORK_SOURCES:
        return "network"
    if "syscheck" in groups:
        return "file"
    if groups & _LOGON_GROUPS:
        return "logon"
    return "other"


def _proc(a: Alert) -> dict | None:
    """The started program of a Sysmon event 1 or a Windows event 4688, with what links it to its parent."""
    ev, system = alert_facts._win(a)
    eid = str(system.get("eventID") or "").strip()
    if alert_facts._is_sysmon(system) and eid == "1":
        pid = ev.get("processGuid") or ev.get("processId")
        parent_id = ev.get("parentProcessGuid") or ev.get("parentProcessId")
        image, parent, parent_command = ev.get("image"), ev.get("parentImage"), ev.get("parentCommandLine")
    elif not alert_facts._is_sysmon(system) and eid == "4688":
        pid, parent_id = ev.get("newProcessId"), ev.get("processId")
        image, parent, parent_command = ev.get("newProcessName"), ev.get("parentProcessName"), None
    else:
        return None
    image = alert_facts._path(image)
    if not image:
        return None
    text = alert_facts._text
    return {"id": text(pid, 80) or None, "parent_id": text(parent_id, 80) or None,
            "image": text(image), "name": alert_facts._name(image),
            "command": text(alert_facts._path(ev.get("commandLine")), alert_facts.MAX_COMMAND) or None,
            "user": text(ev.get("user") or ev.get("subjectUserName"), 120) or None,
            "parent_image": text(alert_facts._path(parent)) or None,
            "parent_command": text(alert_facts._path(parent_command), alert_facts.MAX_COMMAND) or None}


def fact(a: Alert, collector: str, in_incident: bool) -> dict:
    """One alert or stored event as a fact of the pack."""
    d = alert_facts.describe(a)
    proc = _proc(a)
    marks = {c["weight"] for c in d["checks"]}
    weight = "for" if "for" in marks else "against" if "against" in marks else "neutral"
    text = alert_facts._text(a.rule_description, 300)
    if proc:
        by = f" by {alert_facts._name(proc['parent_image'])}" if proc["parent_image"] else ""
        text = f"{proc['name']} was started{by}: {text}"
    return {"ts": a.ts, "collector": collector, "source": alert_facts.SOURCES.get(a.source, a.source),
            "kind": kind_of(a), "host": a.agent_name, "text": text[:600], "weight": weight,
            "ref": f"{a.source}:{a.external_id}"[:220], "in_incident": in_incident, "level": a.level,
            "rule_id": a.rule_id, "event": d["event"], "fields": d["fields"], "checks": d["checks"],
            "message": d["message"], "proc": proc,
            # the address the event came from (a sign-in, a connection): it ties a fact to a reputation result
            "src_ip": str(a.src_ip) if a.src_ip else None}


def _stored(r: IncidentEvidence) -> dict:
    d = r.details if isinstance(r.details, dict) else {}
    return {"ts": r.ts, "collector": r.collector, "kind": r.kind, "host": r.host, "text": r.text, "weight": r.weight,
            "ref": r.ref, "in_incident": False, **{k: d.get(k) for k in _DETAILS},
            "fields": d.get("fields") or [], "checks": d.get("checks") or []}


# --- process tree ---------------------------------------------------------------------------------------------

def _loops(linked: dict[str, str], key: str, parent: str | None) -> bool:
    seen = {key}
    while parent is not None:
        if parent in seen:
            return True
        seen.add(parent)
        parent = linked.get(parent)
    return False


def _when(node: dict) -> str:
    return node["ts"].isoformat() if node["ts"] else ""


def process_tree(facts: list[dict]) -> list[dict]:
    """Which program started which, per computer, from the program-start facts. A parent that has no event of its
    own in the pack is shown from what its child recorded about it (stub)."""
    nodes: dict[str, dict] = {}
    parent_of: dict[str, str] = {}
    for f in facts:
        p = f.get("proc")
        if not p:
            continue
        host = (f.get("host") or "").lower()
        key = f"{host}|{p['id'] or 'image:' + p['image'].lower()}"
        node = nodes.get(key)
        if node is None or node["stub"]:
            if node is None and len(nodes) >= MAX_NODES:
                continue
            nodes[key] = {"name": p["name"], "image": p["image"], "command": p["command"], "user": p["user"],
                          "host": f.get("host"), "ts": f["ts"], "weight": f["weight"], "in_incident": f["in_incident"],
                          "stub": False, "children": []}
        else:                                   # the same program start, as an alert and as a stored event
            node["in_incident"] = node["in_incident"] or f["in_incident"]
            node["weight"] = "for" if "for" in (node["weight"], f["weight"]) else node["weight"]
        if not (p["parent_id"] or p["parent_image"]):
            continue
        parent = f"{host}|{p['parent_id'] or 'image:' + p['parent_image'].lower()}"
        if parent == key:
            continue
        parent_of[key] = parent
        if parent not in nodes:
            image = p["parent_image"]
            nodes[parent] = {"name": alert_facts._name(image) if image else "unknown program", "image": image,
                             "command": p["parent_command"], "user": None, "host": f.get("host"), "ts": None,
                             "weight": "neutral", "in_incident": False, "stub": True, "children": []}
    linked: dict[str, str] = {}
    for key, parent in parent_of.items():
        if not _loops(linked, key, parent):
            linked[key] = parent
            nodes[parent]["children"].append(nodes[key])
    for node in nodes.values():
        node["children"].sort(key=_when)
    return sorted((n for k, n in nodes.items() if k not in linked), key=_when)


# --- the pack -------------------------------------------------------------------------------------------------

def _own_alerts(db: Session, inc: Incident) -> list[Alert]:
    return list(db.execute(select(Alert).join(IncidentAlert, IncidentAlert.alert_id == Alert.id)
                           .where(IncidentAlert.incident_id == inc.id).order_by(Alert.ts).limit(MAX_OWN)).scalars())


def wazuh_connected(db: Session, inc: Incident) -> bool:
    """Whether the incident's customer has a Wazuh connector that is switched on."""
    row = db.execute(select(ConnectorStatus.detail).where(ConnectorStatus.name == "wazuh",
                                                          ConnectorStatus.customer_id == inc.customer_id)).first()
    return row is not None and not (row[0] or {}).get("disabled")


def _run(db: Session, inc: Incident) -> EvidenceRun | None:
    q = select(EvidenceRun).where(EvidenceRun.incident_id == inc.id, EvidenceRun.collector == WAZUH)
    return db.execute(q.execution_options(populate_existing=True)).scalar_one_or_none()


def _entry(key: str, status: str, note: str | None, facts: int, run: EvidenceRun | None = None) -> dict:
    return {"key": key, "name": COLLECTORS[key], "status": status, "note": note, "facts": facts,
            "total": run.total if run else None, "at": run.finished_at if run else None,
            "requested_by": run.requested_by if run else None,
            "window_start": run.window_start if run else None, "window_end": run.window_end if run else None}


def _wazuh_entry(db: Session, inc: Incident, facts: int, now: datetime) -> dict:
    from .incidents import OPEN
    run = _run(db, inc)
    if run is not None:
        note = run.note
        if run.status == "pending":
            note = "Asked for: the Wazuh connector collects it on its next pass, within a few minutes."
        return _entry(WAZUH, run.status, note, facts, run)
    if not wazuh_connected(db, inc):
        return _entry(WAZUH, "not_connected", "Wazuh is not connected for this client.", 0)
    if inc.status in OPEN and inc.last_seen and now - inc.last_seen <= AUTO_AGE:
        return _entry(WAZUH, "pending", "Queued: the Wazuh connector collects it on its next pass.", 0)
    return _entry(WAZUH, "idle", "Not collected for this incident. Collect asks the Wazuh connector for it.", 0)


def pack(db: Session, inc: Incident, now: datetime | None = None, cache: dict | None = None) -> dict:
    from . import enrichment
    now = now or datetime.now(UTC)
    alerts = _own_alerts(db, inc)
    own = [fact(a, ALERTS, True) for a in alerts]
    known = {f["ref"] for f in own}
    rows = db.execute(select(IncidentEvidence).where(IncidentEvidence.incident_id == inc.id)
                      .order_by(IncidentEvidence.ts).execution_options(populate_existing=True)).scalars().all()
    extra = [_stored(r) for r in rows if r.ref not in known]     # an event that is also one of the alerts: once
    facts = sorted([*own, *extra], key=lambda f: f["ts"])
    collectors = [_entry(ALERTS, "collected" if own else "nothing", None, len(own)),
                  _wazuh_entry(db, inc, len(extra), now)]
    return {"incident_id": inc.id, "generated_at": now, "collectors": collectors, "facts": facts,
            "kinds": dict(Counter(f["kind"] for f in facts)),
            "weights": {w: sum(1 for f in facts if f["weight"] == w) for w in ("for", "against", "neutral")},
            "process_tree": process_tree(facts), "enrichment": enrichment.enrich(db, inc, alerts, now, cache)}


def request(db: Session, inc: Incident, who: str, now: datetime | None = None) -> None:
    """Ask the Wazuh connector to collect (again) for this incident. The caller commits."""
    now = now or datetime.now(UTC)
    changed = {"status": "pending", "requested_by": who[:64], "requested_at": now, "note": None}
    stmt = insert(EvidenceRun).values(incident_id=inc.id, collector=WAZUH, customer_id=inc.customer_id, **changed)
    db.execute(stmt.on_conflict_do_update(index_elements=["incident_id", "collector"], set_=changed))


# --- the Wazuh collector (runs inside the Wazuh connector, in the customer's scope) --------------------------------

def window(inc: Incident) -> tuple[datetime, datetime]:
    return inc.first_seen - BEFORE, min(inc.last_seen + AFTER, inc.first_seen + MAX_SPAN)


def due(db: Session, now: datetime, limit: int = PER_PASS) -> list[Incident]:
    """Incidents to collect for now: asked for by a person first, then open recent incidents never collected, then
    ones collected before their window had passed, that have grown since, or whose collection failed."""
    from .incidents import OPEN
    mine = and_(EvidenceRun.incident_id == Incident.id, EvidenceRun.collector == WAZUH)
    out = list(db.execute(select(Incident).join(EvidenceRun, mine).where(EvidenceRun.status == "pending")
                          .order_by(EvidenceRun.requested_at).limit(limit)).scalars())
    if len(out) < limit:
        out += db.execute(select(Incident).where(Incident.status.in_(OPEN), Incident.last_seen >= now - AUTO_AGE,
                                                 ~exists().where(mine))
                          .order_by(Incident.last_seen.desc()).limit(limit - len(out))).scalars()
    if len(out) < limit:
        end_now = func.least(Incident.last_seen + AFTER, Incident.first_seen + MAX_SPAN)
        early = and_(EvidenceRun.finished_at < EvidenceRun.window_end, EvidenceRun.window_end <= now)
        again = and_(EvidenceRun.status.in_(("collected", "nothing")), EvidenceRun.finished_at <= now - AGAIN_AFTER,
                     or_(early, end_now > EvidenceRun.window_end))
        retry = and_(EvidenceRun.status == "failed", EvidenceRun.finished_at <= now - RETRY_AFTER,
                     Incident.last_seen >= now - AUTO_AGE)
        out += db.execute(select(Incident).join(EvidenceRun, mine).where(Incident.status.in_(OPEN), or_(again, retry))
                          .order_by(EvidenceRun.finished_at).limit(limit - len(out))).scalars()
    return out


def _host_like(v: str | None) -> bool:
    from .incidents import _private
    return bool(v) and "@" not in v and " " not in v and not _private(v) and not v.replace(".", "").isdigit()


def agent_ids(db: Session, inc: Incident, alerts: list[Alert]) -> list[str]:
    """Wazuh agent ids of the computers in the incident: the agents of its Wazuh alerts first, then agents whose
    name or address the incident names. The Wazuh server itself (000) is left out."""
    from .incidents import _private
    ids = [i for i, _ in Counter(a.agent_id for a in alerts if a.source == "wazuh" and a.agent_id).most_common()]
    names = {n.split(".")[0].lower() for n in [inc.agent_name, *(a.agent_name for a in alerts if a.source != "wazuh")]
             if _host_like(n)}
    ips = {v for v in [inc.src_ip, *(a.src_ip for a in alerts), *(a.agent_ip for a in alerts)] if v and _private(v)}
    conds = []
    if names:
        conds.append(func.lower(func.split_part(Endpoint.name, ".", 1)).in_(sorted(names)))
    if ips:
        conds.append(Endpoint.ip.in_(sorted(ips)))
    if conds:
        ids += db.execute(select(Endpoint.external_id).where(Endpoint.source == "wazuh", or_(*conds))
                          .order_by(Endpoint.external_id)).scalars()
    return [i for i in dict.fromkeys(ids) if i != "000"][:MAX_AGENTS]


def events_query(ids: list[str], start: datetime, end: datetime) -> dict:
    return {"size": MAX_EVENTS, "track_total_hits": True,
            "sort": [{"rule.level": {"order": "desc"}}, {"timestamp": {"order": "asc"}}],
            "query": {"bool": {"filter": [
                {"range": {"timestamp": {"gte": start.isoformat(), "lte": end.isoformat()}}},
                {"terms": {"agent.id": ids}},
                {"range": {"rule.level": {"gte": MIN_LEVEL}}}]}}}


def _clean(value):
    """PostgreSQL stores no NUL characters, and logs written by an attacker may hold them."""
    if isinstance(value, str):
        return value.replace("\x00", "")
    return json.loads(json.dumps(value, default=str).replace("\\u0000", ""))


def _finish(db: Session, inc: Incident, status: str, now: datetime, start: datetime, end: datetime, *,
            facts: int = 0, total: int | None = None, note: str | None = None) -> str:
    changed = {"status": status, "finished_at": now, "facts": facts, "total": total,
               "note": _clean(note)[:500] if note else None, "window_start": start, "window_end": end}
    stmt = insert(EvidenceRun).values(incident_id=inc.id, collector=WAZUH, customer_id=inc.customer_id,
                                      requested_at=now, **changed)
    db.execute(stmt.on_conflict_do_update(index_elements=["incident_id", "collector"], set_=changed))
    db.commit()
    return status


def collect_wazuh(db: Session, inc: Incident, indexer, auth: str, now: datetime | None = None) -> str:
    """Read the events around one incident from the Wazuh indexer (one search, nothing written there) and store
    them as facts, replacing what was stored before. Returns the status reported."""
    from .connectors.wazuh import daily_indices, normalise
    now = now or datetime.now(UTC)
    ids = agent_ids(db, inc, _own_alerts(db, inc))
    start, end = window(inc)
    if not ids:
        return _finish(db, inc, "nothing", now, start, end,
                       note="No computer with a Wazuh agent is named in this incident.")
    index = urllib.parse.quote(daily_indices(start, end), safe="*,-.")
    status, body = indexer.request("POST", f"/{index}/_search?ignore_unavailable=true", {"Authorization": auth},
                                   events_query(ids, start, end))
    if status in (401, 403):
        raise PermissionError(f"Wazuh indexer refused the read-only account ({status})")
    if status != 200 or not isinstance(body, dict):
        raise RuntimeError(f"Wazuh indexer answered {status}")
    hits = body.get("hits") if isinstance(body.get("hits"), dict) else {}
    total = hits.get("total")
    total = total.get("value") if isinstance(total, dict) else total
    rows: dict[str, dict] = {}
    for hit in hits.get("hits") or []:
        n = normalise(hit) if isinstance(hit, dict) else None
        if not n:
            continue
        f = fact(Alert(**n), WAZUH, False)
        rows[f["ref"]] = {"customer_id": inc.customer_id, "incident_id": inc.id, "collector": WAZUH,
                          "ref": _clean(f["ref"]), "ts": f["ts"], "kind": f["kind"],
                          "host": _clean(f["host"]) if f["host"] else None, "text": _clean(f["text"]),
                          "weight": f["weight"], "details": _clean({k: f[k] for k in _DETAILS})}
    db.execute(delete(IncidentEvidence).where(IncidentEvidence.incident_id == inc.id,
                                              IncidentEvidence.collector == WAZUH))
    if rows:
        db.execute(insert(IncidentEvidence).values(list(rows.values())))
    total = total if isinstance(total, int) else len(rows)
    if not rows:
        note = f"Wazuh stored no events at level {MIN_LEVEL} or above for {len(ids)} computer(s) in the window."
    elif total > len(rows):
        note = f"{total} events matched; the {len(rows)} with the highest level are kept. See Wazuh for the rest."
    else:
        note = None
    return _finish(db, inc, "collected" if rows else "nothing", now, start, end, facts=len(rows), total=total,
                   note=note)


def collect_due(db: Session, indexer, auth: str, now: datetime | None = None, limit: int = PER_PASS) -> int:
    """Collect for the incidents that are due. One incident's failure is reported on that incident and does not
    stop the others. Returns how many were handled."""
    now = now or datetime.now(UTC)
    done = 0
    for inc in due(db, now, limit):
        try:
            collect_wazuh(db, inc, indexer, auth, now)
        except (PermissionError, RuntimeError, ValueError, TypeError, KeyError, OSError, SQLAlchemyError) as exc:
            db.rollback()
            start, end = window(inc)
            _finish(db, inc, "failed", now, start, end, note=f"{type(exc).__name__}: {exc}")
        done += 1
    return done
