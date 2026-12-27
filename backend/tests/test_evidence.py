"""The evidence pack: an incident's alerts and the Wazuh events around them as one list of dated facts, what each
collector reported, the process tree, and that one customer's evidence stays with that customer."""

from datetime import UTC, datetime, timedelta

from sqlalchemy import select, text

from cybersentinel import evidence
from cybersentinel.connectors import wazuh
from cybersentinel.db import set_scope
from cybersentinel.models import (
    Alert,
    AuditLog,
    ConnectorStatus,
    Endpoint,
    EvidenceRun,
    Incident,
    IncidentAlert,
    IncidentEvidence,
)

from .conftest import H, first_customer, make_customer

NOW = datetime.now(UTC).replace(microsecond=0)
SYSMON = {"providerName": "Microsoft-Windows-Sysmon", "channel": "Microsoft-Windows-Sysmon/Operational"}
WORD = "C:\\\\Program Files\\\\Microsoft Office\\\\WINWORD.EXE"
POWERSHELL = "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"
_n = [0]


def _start(image, guid, parent_image, parent_guid, command=None):
    return {"data": {"win": {"system": {**SYSMON, "eventID": "1"}, "eventdata": {
        "image": image, "processGuid": guid, "parentImage": parent_image, "parentProcessGuid": parent_guid,
        "commandLine": command or image, "user": "CORP\\\\sara"}}}}


def _alert(db, minutes_ago, rule, raw=None, agent="PC-84", agent_id="012", source="wazuh", level=10, groups=()):
    _n[0] += 1
    a = Alert(source=source, external_id=f"ev/{_n[0]}", ts=NOW - timedelta(minutes=minutes_ago), severity="high",
              level=level, rule_id=str(92000 + _n[0]), rule_description=rule, rule_groups=list(groups), mitre_ids=[],
              mitre_tactics=[], agent_id=agent_id, agent_name=agent, raw=raw or {})
    db.add(a)
    db.flush()
    return a


def _incident(db, alerts, **kw):
    inc = Incident(title=kw.pop("title", "Suspicious program"), severity="high", status=kw.pop("status", "new"),
                   rule=kw.pop("rule", "single"), dedup_key=f"ev{_n[0]}", summary="", mitre_ids=[],
                   alert_count=len(alerts),
                   first_seen=min(a.ts for a in alerts), last_seen=max(a.ts for a in alerts), **kw)
    db.add(inc)
    db.flush()
    for a in alerts:
        db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
    db.commit()
    return inc


def _connected(db):
    db.add(ConnectorStatus(name="wazuh", last_success=NOW, detail={}))
    db.commit()


def _case(db):
    a = _alert(db, 20, "Sysmon - Suspicious Process - powershell.exe",
               _start(POWERSHELL, "{g-2}", WORD, "{g-1}", "powershell.exe -enc " + "QUJD" * 12))
    return _incident(db, [a])


def _hit(doc_id, minutes_ago, level, description, data=None, agent_id="012", agent="PC-84"):
    ts = (NOW - timedelta(minutes=minutes_ago)).isoformat()
    return {"_index": "wazuh-alerts-4.x-2026.12.27", "_id": doc_id, "_source": {
        "timestamp": ts, "rule": {"id": "61603", "level": level, "description": description, "groups": ["sysmon"]},
        "agent": {"id": agent_id, "name": agent, "ip": "10.1.2.84"}, "data": data or {}}}


class FakeIndexer:
    def __init__(self, hits=(), total=None, status=200):
        self.hits, self.total, self.status, self.calls = list(hits), total, status, []

    def request(self, method, path, headers, body=None):
        self.calls.append((method, path, body))
        total = len(self.hits) if self.total is None else self.total
        return self.status, {"hits": {"total": {"value": total}, "hits": self.hits}}


def _collector(pack, key):
    return next(c for c in pack["collectors"] if c["key"] == key)


def test_the_pack_lists_the_incidents_alerts_as_facts_with_a_process_tree(db):
    inc = _case(db)
    p = evidence.pack(db, inc, NOW)
    assert _collector(p, "alerts")["status"] == "collected" and _collector(p, "alerts")["facts"] == 1
    assert _collector(p, "wazuh_events")["status"] == "not_connected"        # nobody has set Wazuh up here
    f = p["facts"][0]
    assert f["kind"] == "process" and f["host"] == "PC-84" and f["in_incident"] and f["ref"].startswith("wazuh:ev/")
    assert f["text"].startswith("powershell.exe was started by winword.exe")
    assert f["weight"] == "for"                              # an Office program starting a shell, a hidden command
    assert p["kinds"] == {"process": 1} and p["weights"]["for"] == 1
    root = p["process_tree"][0]
    assert root["name"] == "winword.exe" and root["stub"] and root["ts"] is None
    child = root["children"][0]
    assert child["name"] == "powershell.exe" and not child["stub"] and child["in_incident"] and child["user"]


def test_the_wazuh_collector_stores_the_events_around_the_alert(db):
    _connected(db)
    inc = _case(db)
    assert _collector(evidence.pack(db, inc, NOW), "wazuh_events")["status"] == "pending"       # queued by itself
    cmd = _start("C:\\\\Windows\\\\System32\\\\cmd.exe", "{g-3}", POWERSHELL, "{g-2}", "cmd.exe /c whoami")
    hits = [_hit("a1", 19, 5, "Process creation", cmd["data"]),
            _hit("a2", 18, 3, "File created", {"win": {"system": {**SYSMON, "eventID": "11"}, "eventdata": {
                "image": POWERSHELL, "targetFilename": "C:\\\\Users\\\\Public\\\\x.dll"}}}),
            _hit("a3", 25, 4, "Windows logon success", {"win": {"system": {
                "providerName": "Microsoft-Windows-Security-Auditing", "eventID": "4624"},
                "eventdata": {"targetUserName": "sara", "logonType": "3", "bad\x00key": "nul\x00byte"}}}),
            {"_index": "x", "_id": "broken", "_source": {"rule": {"level": "?"}}}]
    fake = FakeIndexer(hits)
    assert evidence.collect_due(db, fake, "Basic x", NOW) == 1
    method, path, q = fake.calls[0]
    assert method == "POST" and "/_search?ignore_unavailable=true" in path and "wazuh-alerts-4.x-" in path
    start, agents, level = q["query"]["bool"]["filter"]
    assert agents == {"terms": {"agent.id": ["012"]}} and level == {"range": {"rule.level": {"gte": 3}}}
    assert datetime.fromisoformat(start["range"]["timestamp"]["gte"]) == inc.first_seen - timedelta(minutes=30)
    assert datetime.fromisoformat(start["range"]["timestamp"]["lte"]) == inc.last_seen + timedelta(minutes=30)
    assert q["size"] == evidence.MAX_EVENTS and q["sort"][0] == {"rule.level": {"order": "desc"}}

    p = evidence.pack(db, inc, NOW)
    c = _collector(p, "wazuh_events")
    assert (c["status"], c["facts"], c["total"]) == ("collected", 3, 4)                         # one unreadable
    assert [f["kind"] for f in p["facts"]] == ["logon", "process", "process", "file"]           # by time
    assert [f["in_incident"] for f in p["facts"]] == [False, True, False, False]
    assert p["kinds"] == {"process": 2, "file": 1, "logon": 1}
    word = p["process_tree"][0]
    assert [n["name"] for n in word["children"]] == ["powershell.exe"]
    assert [n["name"] for n in word["children"][0]["children"]] == ["cmd.exe"]                  # across collectors
    stored = db.execute(select(IncidentEvidence)).scalars().all()
    assert {r.customer_id for r in stored} == {first_customer(db)} and all(r.ref.startswith("wazuh:") for r in stored)
    assert evidence.collect_due(db, fake, "Basic x", NOW) == 0                                  # nothing is due now


def test_an_event_that_is_also_an_alert_is_listed_once_and_more_than_the_limit_is_said(db):
    _connected(db)
    inc = _case(db)
    own = db.execute(select(Alert)).scalar_one()
    index, doc = own.external_id.split("/")
    hit = _hit(doc, 20, 10, "The same event", own.raw["data"])
    hit["_index"] = index
    fake = FakeIndexer([hit, _hit("b1", 21, 3, "Another event")], total=950)
    evidence.collect_due(db, fake, "Basic x", NOW)
    p = evidence.pack(db, inc, NOW)
    assert len(p["facts"]) == 2 and sum(f["in_incident"] for f in p["facts"]) == 1
    c = _collector(p, "wazuh_events")
    assert c["facts"] == 1 and c["total"] == 950 and "950 events matched" in c["note"]


def test_the_collector_says_nothing_found_and_failed_apart(db):
    _connected(db)
    inc = _case(db)
    evidence.collect_due(db, FakeIndexer([]), "Basic x", NOW)
    c = _collector(evidence.pack(db, inc, NOW), "wazuh_events")
    assert c["status"] == "nothing" and "no events at level 3" in c["note"]

    evidence.request(db, inc, "sara")
    db.commit()
    assert _collector(evidence.pack(db, inc, NOW), "wazuh_events")["status"] == "pending"
    evidence.collect_due(db, FakeIndexer(status=503), "Basic x", NOW)
    c = _collector(evidence.pack(db, inc, NOW), "wazuh_events")
    assert c["status"] == "failed" and "503" in c["note"] and c["requested_by"] == "sara"
    assert evidence.due(db, NOW + timedelta(minutes=5)) == []                       # not hammered
    assert [i.id for i in evidence.due(db, NOW + timedelta(minutes=31))] == [inc.id]            # tried again later


def test_one_failure_does_not_stop_the_next_incident(db):
    _connected(db)
    first, second = _case(db), _case(db)

    class Flaky(FakeIndexer):
        def request(self, method, path, headers, body=None):
            if not self.calls:
                self.calls.append((method, path, body))
                raise OSError("connection reset")
            return super().request(method, path, headers, body)

    assert evidence.collect_due(db, Flaky([_hit("c1", 19, 3, "An event")]), "Basic x", NOW) == 2
    got = {evidence.pack(db, i, NOW)["collectors"][1]["status"] for i in (first, second)}
    assert got == {"failed", "collected"}


def test_computers_are_found_through_the_wazuh_agent_list(db):
    _connected(db)
    db.add(Endpoint(source="wazuh", external_id="044", name="PC-90.corp.example", ip="10.1.2.90", status="active",
                    updated_at=NOW))
    db.add(Endpoint(source="wazuh", external_id="000", name="siem", ip="10.1.2.5", status="active", updated_at=NOW))
    a = _alert(db, 10, "Threat detected", source="sentinelone", agent="pc-90", agent_id=None)
    inc = _incident(db, [a], agent_name="pc-90")
    assert evidence.agent_ids(db, inc, [a]) == ["044"]
    b = _alert(db, 10, "Sign-in from a new country", source="m365", agent=None, agent_id=None)
    cloud = _incident(db, [b], subject="sara@example.com")
    fake = FakeIndexer([_hit("d1", 9, 3, "x")])
    evidence.collect_wazuh(db, cloud, fake, "Basic x", NOW)
    c = _collector(evidence.pack(db, cloud, NOW), "wazuh_events")
    assert c["status"] == "nothing" and "No computer with a Wazuh agent" in c["note"] and fake.calls == []


def test_only_open_recent_incidents_are_collected_without_being_asked(db):
    _connected(db)
    old = _incident(db, [_alert(db, 60 * 24 * 5, "Old alert")])
    closed = _incident(db, [_alert(db, 30, "Closed alert")], status="resolved")
    fresh = _incident(db, [_alert(db, 20, "Fresh alert")])
    assert [i.id for i in evidence.due(db, NOW)] == [fresh.id]
    assert _collector(evidence.pack(db, old, NOW), "wazuh_events")["status"] == "idle"
    evidence.request(db, closed, "sara")
    db.commit()
    assert [i.id for i in evidence.due(db, NOW)] == [closed.id, fresh.id]            # asked for comes first

    evidence.collect_due(db, FakeIndexer([]), "Basic x", NOW)                         # before the window has passed
    assert evidence.due(db, NOW + timedelta(minutes=5)) == []
    assert [i.id for i in evidence.due(db, NOW + timedelta(minutes=31))] == [fresh.id]           # once it has


def test_the_connector_collects_on_every_pass_and_a_failure_never_stops_the_feed(db, monkeypatch):
    seen = []
    monkeypatch.setattr(evidence, "collect_due", lambda d, indexer, auth: seen.append(auth) or 2)
    wazuh._evidence(db, object(), "Basic x")
    assert seen == ["Basic x"]

    def broken(d, indexer, auth):
        raise RuntimeError("no")

    monkeypatch.setattr(evidence, "collect_due", broken)
    wazuh._evidence(db, object(), "Basic x")                                          # logged, not raised


def test_evidence_stays_with_its_customer(db):
    a, b = first_customer(db), make_customer(db)
    set_scope(db, b)
    _connected(db)
    theirs = _case(db).id
    evidence.collect_due(db, FakeIndexer([_hit("e1", 19, 3, "An event")]), "Basic x", NOW)
    rows = db.execute(text("SELECT customer_id FROM events.incident_evidence UNION ALL "
                           "SELECT customer_id FROM events.incident_evidence_runs")).scalars().all()
    assert rows == [b, b]
    other = _case(db).id
    set_scope(db, a)
    assert db.execute(select(IncidentEvidence)).first() is None and db.execute(select(EvidenceRun)).first() is None
    assert evidence.due(db, NOW + timedelta(hours=1)) == []
    assert db.execute(select(Incident.id).where(Incident.id == theirs)).first() is None
    set_scope(db, None)
    inc = db.execute(select(Incident).where(Incident.id == other)).scalar_one()
    # a platform session writes for the incident's customer, not for the first one
    evidence.collect_wazuh(db, inc, FakeIndexer([_hit("e2", 19, 3, "An event")]), "Basic x", NOW)
    rows = db.execute(text("SELECT customer_id FROM events.incident_evidence UNION ALL "
                           "SELECT customer_id FROM events.incident_evidence_runs")).scalars().all()
    assert rows == [b, b, b, b]


def test_evidence_endpoints_permissions_and_audit(client, login_as, db):
    _connected(db)
    inc = _case(db)
    url = f"/api/v1/incidents/{inc.id}/evidence"
    login_as(["platform_admin"])
    assert client.get(url).status_code == 403
    login_as(["customer_viewer"])
    r = client.get(url)
    assert r.status_code == 200 and r.json()["facts"][0]["kind"] == "process"
    assert r.json()["process_tree"][0]["children"][0]["name"] == "powershell.exe"
    assert client.post(f"{url}/collect", headers=H).status_code == 403
    assert client.get("/api/v1/incidents/999999/evidence").status_code == 404
    login_as(["soc_analyst"], username="sara")
    r = client.post(f"{url}/collect", headers=H)
    assert r.status_code == 202
    c = _collector(r.json(), "wazuh_events")
    assert c["status"] == "pending" and c["requested_by"] == "sara"
    assert db.query(AuditLog).filter(AuditLog.action == "incident.evidence_collect").count() == 1
    db.execute(text("DELETE FROM core.connector_status"))
    db.commit()
    assert client.post(f"{url}/collect", headers=H).status_code == 409                # nothing to ask
