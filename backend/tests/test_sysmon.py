"""Sysmon: coverage from the Wazuh API and indexer (read-only), the EP-14 finding, and one EP-13 incident per
computer for the Cyber Sentinel Sysmon detections."""

from datetime import UTC, datetime, timedelta

from cybersentinel import incidents, investigation, sysmon
from cybersentinel.models import Alert, Endpoint, Incident

NOW = datetime.now(UTC)


class FakeApi:
    """Wazuh manager API: process inventory and log collection settings per agent id."""

    def __init__(self, procs: dict, channels: dict, deny: bool = False):
        self.procs, self.channels, self.deny, self.calls = procs, channels, deny, []

    def request(self, method, path, headers, body=None):
        self.calls.append((method, path))
        assert method == "GET" and headers["Authorization"] == "Bearer tok"
        agent = path.split("/")[2].split("?")[0]
        if path.startswith("/syscollector/"):
            if self.deny:
                return 403, {"title": "Permission Denied"}
            return 200, {"data": {"affected_items": [{"name": n} for n in self.procs.get(agent, [])]}}
        if path.endswith("/config/logcollector/localfile"):
            files = [{"location": loc, "logformat": "eventchannel"} for loc in self.channels.get(agent, [])]
            return 200, {"data": {"localfile": files}, "error": 0}
        return 404, {}


class FakeIndexer:
    def __init__(self, last: dict):
        self.last, self.queries = last, []

    def request(self, method, path, headers, body=None):
        self.queries.append(body)
        buckets = [{"key": k, "doc_count": 3, "last": {"value_as_string": v}} for k, v in self.last.items()]
        return 200, {"aggregations": {"agents": {"buckets": buckets}}}


def _agents(db):
    rows = [("001", "PC-1", "Microsoft Windows 11 Pro 10.0.26100", NOW), ("002", "PC-2", "Windows 10 Pro", NOW),
            ("003", "PC-3", "Microsoft Windows 11 Pro", NOW), ("004", "lnx-01", "Ubuntu 24.04", NOW),
            ("005", "OLD-PC", "Windows 10 Pro", NOW - timedelta(days=12)), ("000", "wazuh-manager", "Windows?", NOW)]
    for ext, name, os_, seen in rows:
        db.add(Endpoint(source="wazuh", external_id=ext, name=name, ip=None, os=os_, status="active", version="v4.14",
                        groups=["default"], last_seen=seen, updated_at=NOW))
    db.commit()


def _collect(db, **kw):
    sysmon_log = ["Microsoft-Windows-Sysmon/Operational"]
    api = FakeApi({"001": ["Sysmon64.exe", "svchost.exe"], "002": ["Sysmon64.exe"], "003": ["explorer.exe"]},
                  {"001": ["Security", *sysmon_log], "002": ["Security", "System"]}, **kw)
    idx = FakeIndexer({"001": (NOW - timedelta(hours=2)).isoformat()})
    return sysmon.collect(db, api, "tok", idx, "Basic x", NOW), api, idx


def test_coverage_states_and_findings(db, client, login_as):
    _agents(db)
    assert sysmon.findings(db, NOW) == [] and sysmon.coverage(db, NOW)["started"] is False   # not rolled out yet
    n, api, idx = _collect(db)
    assert n == 3                                   # Windows, seen this week, not the manager (000)
    assert {"terms": {"rule.groups": ["sysmon", "cybersentinel_sysmon"]}} in idx.queries[0]["query"]["bool"]["filter"]
    assert not any("/004" in p or "/005" in p for _, p in api.calls)
    cov = sysmon.coverage(db, NOW)
    states = {c["name"]: c["state"] for c in cov["computers"]}
    assert states == {"PC-1": "ok", "PC-2": "not_collected", "PC-3": "missing"}
    assert cov["started"] and cov["counts"] == {"ok": 1, "not_collected": 1, "missing": 1, "unknown": 0}
    assert cov["error"] is None and not sysmon.due(db, NOW) and sysmon.due(db, NOW + timedelta(hours=7))

    f = sysmon.findings(db, NOW)
    assert [x["code"] for x in f] == ["EP-14", "EP-14"] and all(x["severity"] == "medium" for x in f)
    assert f[0]["title"] == "1 Windows computer(s) without Sysmon: PC-3"
    assert f[1]["title"].startswith("1 computer(s) run Sysmon but Wazuh does not read its log: PC-2")

    login_as(["soc_analyst"])
    d = client.get("/api/v1/endpoints/summary").json()
    assert d["sysmon"]["counts"]["ok"] == 1 and len(d["sysmon"]["computers"]) == 3
    queue = client.get("/api/v1/alerts/queue").json()["findings"]
    assert sum(1 for x in queue if x["code"] == "EP-14") == 2


def test_inventory_not_allowed_is_reported_not_fatal(db):
    _agents(db)
    _collect(db, deny=True)
    cov = sysmon.coverage(db, NOW)
    assert "process inventory" in cov["error"]
    # PC-1 still counts as covered: its Sysmon events reached Wazuh
    assert {c["name"]: c["state"] for c in cov["computers"]} == {"PC-1": "ok", "PC-2": "unknown", "PC-3": "unknown"}
    sysmon.save_error(db, "RuntimeError: boom", NOW)
    assert sysmon.state(db)["error"] == "RuntimeError: boom" and sysmon.state(db)["agents"]


def _alert(db, n, minutes_ago, rule, level, groups, agent="PC-1", raw=None):
    a = Alert(source="wazuh", external_id=f"s/{n}", ts=NOW - timedelta(minutes=minutes_ago), severity="high",
              level=level, rule_id=str(100800 + n), rule_description=rule, rule_groups=groups, mitre_ids=["T1059.001"],
              mitre_tactics=["Execution"], agent_name=agent, src_ip=None, raw=raw or {})
    db.add(a)
    return a


def test_sysmon_detections_make_one_incident_per_computer(db):
    _agents(db)
    _collect(db)
    image = "C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe"   # doubled, as Wazuh stores it
    cmd = "powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0A"
    ev = {"data": {"win": {"eventdata": {"image": image, "commandLine": cmd}}}}
    _alert(db, 2, 20, "PowerShell ran an encoded (hidden) command", 12, ["cybersentinel_sysmon"], raw=ev)
    lsass = {"data": {"win": {"eventdata": {"sourceImage": "C:\\Users\\bob\\AppData\\Local\\Temp\\x.exe"}}}}
    _alert(db, 20, 10, "A program read the memory of LSASS, where Windows keeps passwords", 15,
           ["cybersentinel_sysmon"], raw=lsass)
    _alert(db, 0, 30, "Sysmon started or its configuration changed (Cyber Sentinel heartbeat)", 3,
           ["cybersentinel_sysmon", "cybersentinel_sysmon_heartbeat"])
    _alert(db, 30, 5, "Integrity checksum changed", 12, ["ossec", "syscheck"])       # not Sysmon: its own EP-01
    db.commit()
    incidents.run(db, NOW)
    rows = db.query(Incident).order_by(Incident.id).all()
    sm = [i for i in rows if i.rule == "sysmon"]
    assert len(sm) == 1 and sm[0].code == "EP-13" and sm[0].subject == "PC-1" and sm[0].severity == "critical"
    assert sm[0].alert_count == 2 and sm[0].title == "Suspicious program activity on PC-1: 2 kinds"
    assert "powershell.exe: powershell.exe -enc SQBFAFgAIAAoAE4AZQB3AC0A" in sm[0].summary
    assert "x.exe" in sm[0].summary
    assert [i.code for i in rows if i.rule == "high_level"] == ["EP-01"]
    assert sm[0].verdict in ("check", "likely")        # never handled automatically

    r = investigation.investigate(db, sm[0], NOW)
    checks = {c["id"]: c for c in r["checks"]}
    assert checks["sysmon"]["status"] == "clear" and "pc-1" in checks["sysmon"]["answer"]
    assert checks["detections"]["status"] == "found"
