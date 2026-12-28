# ruff: noqa: E501  (test data)
"""Backup Security (Veeam through Wazuh): the ruleset shipped for the Wazuh server, the details read from each event
message, the connector copying the events, the Backup Security page, its findings and the ISO 27001 control."""

import re
import xml.etree.ElementTree as ET  # noqa: S405  (our own file from the repository)
from datetime import UTC, datetime, timedelta
from pathlib import Path

from cybersentinel import backup, compliance
from cybersentinel.connectors import wazuh
from cybersentinel.models import Alert

RULES = Path(__file__).resolve().parents[2] / "deploy" / "backup" / "wazuh" / "cybersentinel_veeam_rules.xml"
PARENT = "119900"

# name: (event id, message, rule expected to store it)
EVENTS = {
    "job_ok": ("190", "Backup job 'Daily VMs' finished with Success. Job details: 12 of 12 VMs processed", "119910"),
    "job_warn": ("190", "Backup job 'Daily VMs' finished with Warning. Job details: 1 VM had warnings", "119911"),
    "job_fail": ("190", "Backup job 'File servers' finished with Failed. Job details: Error: repository is not available", "119912"),
    "copy_ok": ("490", "Backup Copy job 'Offsite copy' finished with Success.", "119910"),
    "agent_fail": ("790", "Agent Backup job Laptops finished with Failed.", "119912"),
    "task_ok": ("150", "VM 'DC01' task has finished with 'Success' state.", "119913"),
    "task_fail": ("150", "VM 'FS01' task has finished with 'Failed' state. Task details: snapshot could not be created", "119914"),
    "config_ok": ("40700", "Configuration backup has been completed. Result: Success", "119915"),
    "config_fail": ("40700", "Configuration backup has been completed. Result: Failed", "119916"),
    "sure_ok": ("390", "SureBackup job 'Weekly test' finished with Success.", "119917"),
    "sure_fail": ("390", "SureBackup job 'Weekly test' finished with Failed.", "119918"),
    "restore": ("290", "The restore session has finished with Success state.", "119919"),
    "job_deleted": ("23090", "Backup job Archive has been deleted", "119920"),
    "point_deleted": ("10050", "Restore point for VM FS01 has been removed by user CORP\\tempadmin", "119921"),
    "retention": ("10050", "Restore point for VM 'RDP3' has been removed by user SYSTEM.", "119940"),
    "retention_long": ("10050", "Restore point for VM 'RDP3' has been removed by user NT AUTHORITY\\SYSTEM", "119940"),
    "point_deleted_lookalike": ("10050", "Restore point for VM FS01 has been removed by user CORP\\systemadmin", "119921"),
    "repo_deleted": ("28200", "Backup repository Main has been deleted", "119923"),
    "delete_refused": ("41800", "Failed attempt to delete backup from 172.16.30.99", "119924"),
    "mfa_off": ("40201", "Multi-factor authentication has been disabled by CORP\\tempadmin", "119927"),
    "malware": ("41600", "Potential malware activity detected: FS01, encrypted data", "119929"),
    "job_changed": ("23050", "Backup job Daily VMs has been modified", "119931"),
    "repo_changed": ("28100", "Backup repository Main has been modified", "119932"),
    "mfa_bad": ("40205", "Invalid MFA code has been entered for CORP\\tempadmin", "119936"),
    "repo_lost": ("21224", "Backup server has lost connection to backup repository Main", "119938"),
    "job_started": ("110", "Backup job Daily VMs has been started by user CORP\\svc-veeam", None),
    "point_created": ("10010", "VM DC01 restore point has been created", None),
    "licence_report": ("41300", "License report has been created", None),
}


def _rules():
    root = ET.fromstring(RULES.read_text(encoding="utf-8"))  # noqa: S314
    out = []
    for r in root.findall("rule"):
        fields = {f.get("name"): re.compile(f.text) for f in r.findall("field")}
        out.append({"id": r.get("id"), "level": int(r.get("level")), "fields": fields,
                    "parent": (r.findtext("if_sid") or "").strip(), "after": (r.findtext("if_matched_sid") or "").strip(),
                    "no_log": r.findtext("options") == "no_log", "group": r.findtext("group") or ""})
    return out


def _fits(rule: dict, event_id: str, message: str) -> bool:
    values = {"win.system.eventID": event_id, "win.system.message": message, "win.system.channel": "Veeam Backup"}
    return all(rx.search(values[name]) for name, rx in rule["fields"].items())


def _match(event_id: str, message: str) -> str | None:
    """Which rule would store this event: a child of the parent must match, then a matching child of it takes over.
    Events that only match the parent are not stored (no_log)."""
    rules = _rules()
    won = next((r for r in rules if r["parent"] == PARENT and _fits(r, event_id, message)), None)
    while won is not None:
        nxt = next((r for r in rules if r["parent"] == won["id"] and _fits(r, event_id, message)), None)
        if nxt is None:
            return won["id"]
        won = nxt
    return None


def test_ruleset_is_well_formed_and_matches_the_module():
    rules = _rules()
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids)) and all(119900 <= int(i) <= 119949 for i in ids)
    parent = next(r for r in rules if r["id"] == PARENT)
    assert parent["no_log"] and parent["parent"] == "60000, 60009, 60010, 60011, 60012" and parent["fields"]["win.system.channel"].search("Veeam Backup")
    assert all(r["parent"] or r["after"] for r in rules)                # every rule hangs off the event log
    stored = {r["id"] for r in rules if not r["no_log"] and r["level"] > 0}
    assert stored == set(backup.KINDS)                                  # every stored rule has a meaning on the page
    assert ET.fromstring(RULES.read_text(encoding="utf-8")).get("name") == f"{backup.GROUP},"  # noqa: S314
    # one event id belongs to one rule only, so the order of the rules in the file never matters
    seen: dict[str, str] = {}
    for r in rules:
        if r["parent"] == PARENT:
            for event_id in re.findall(r"\d+", r["fields"]["win.system.eventID"].pattern):
                assert seen.setdefault(event_id, r["id"]) == r["id"], event_id


def test_sample_events_reach_the_right_rule():
    for name, (event_id, message, want) in EVENTS.items():
        assert _match(event_id, message) == want, name


def test_retention_by_veeam_itself_does_not_count_as_many_deletions():
    by = {r["id"]: r for r in _rules()}
    assert by["119940"]["parent"] == "119921" and by["119940"]["level"] == 3       # a record, under the deletion rule
    assert by["119922"]["after"] == "119921" and by["119922"]["level"] == 12       # ten by a person: still an incident
    root = ET.fromstring(RULES.read_text(encoding="utf-8"))  # noqa: S314
    burst = next(r for r in root.findall("rule") if r.get("id") == "119941")
    assert burst.findtext("if_matched_sid") == "119940" and burst.get("level") == "12"
    assert int(burst.get("frequency")) >= 50 and burst.get("timeframe") == "600"   # far above a normal night


def test_retention_is_counted_but_is_not_tampering(db):
    now = datetime.now(UTC)
    rows = []
    for i, (key, rule_id) in enumerate([("retention", None), ("retention", None), ("retention", "119921"),
                                        ("retention", "119922"), ("point_deleted", None)]):
        hit = _hit(100 + i, key, now - timedelta(hours=1, minutes=i))
        if rule_id:                                     # stored before rule 119940 existed
            hit["_source"]["rule"].update(id=rule_id, level=12 if rule_id == "119922" else 8)
        rows.append(Alert(**wazuh.normalise(hit)))
    db.add_all(rows)
    db.commit()
    s = backup.summary(db, now, 7)
    assert [e["kind"] for e in s["tamper"]] == ["point_deleted"] and s["kpis"]["tamper"] == 1
    assert s["changes"] == [] and {k["key"]: k["count"] for k in s["kinds"]} == {"retention": 4, "point_deleted": 1}
    found = backup.findings(db, now)
    assert [f["code"] for f in found] == ["BK-03"] and found[0]["subject"] == "CORP\\tempadmin"


def _hit(i, key, ts, agent="VEEAM01"):
    event_id, message, rule_id = EVENTS[key]
    level = next(r["level"] for r in _rules() if r["id"] == rule_id)
    return {"_index": "wazuh-alerts-4.x-2026.12.22", "_id": f"vb{i}",
            "_source": {"timestamp": ts.isoformat(), "location": "EventChannel",
                        "agent": {"id": "014", "name": agent, "ip": "172.16.20.15"}, "manager": {"name": "tsh-siem"},
                        "rule": {"id": rule_id, "level": level, "description": "Veeam event", "groups": [backup.GROUP]},
                        "data": {"win": {"system": {"eventID": event_id, "channel": "Veeam Backup", "providerName": "Veeam MP",
                                                    "severityValue": "INFORMATION", "message": f'"{message}"'},
                                         "eventdata": {}}}}}


def _raw(key):
    return wazuh.normalise(_hit(0, key, datetime.now(UTC)))["raw"]


def test_details_read_from_the_message():
    p = backup.parse(_raw("job_fail"))
    assert p["event_id"] == "190" and p["job"] == "File servers" and p["job_type"] == "Backup" and p["result"] == "failed"
    p = backup.parse(_raw("copy_ok"))
    assert p["job"] == "Offsite copy" and p["job_type"] == "Backup Copy" and p["result"] == "success"
    p = backup.parse(_raw("agent_fail"))
    assert p["job"] == "Laptops" and p["job_type"] == "Agent Backup" and p["result"] == "failed"
    p = backup.parse(_raw("task_fail"))
    assert p["machine"] == "FS01" and p["result"] == "failed" and p["job"] is None
    p = backup.parse(_raw("point_deleted"))
    assert p["machine"] == "FS01" and p["user"] == "CORP\\tempadmin"
    assert backup.parse(_raw("job_deleted"))["job"] == "Archive"
    assert backup.parse(_raw("config_fail"))["result"] == "failed"
    assert backup.parse(_raw("mfa_off"))["user"] == "CORP\\tempadmin"
    named = _hit(0, "job_changed", datetime.now(UTC))
    named["_source"]["data"]["win"]["eventdata"] = {"userName": "CORP\\veeamadmin"}
    assert backup.parse(wazuh.normalise(named)["raw"])["user"] == "CORP\\veeamadmin"
    empty = backup.parse(None)
    assert empty["job"] is None and empty["result"] is None and empty["message"] == ""
    assert backup.parse({"data": {"win": {"system": {"severityValue": "ERROR"}}}})["by_severity"] == "failed"


def test_connector_copies_veeam_records_from_level_3():
    q = wazuh.alert_query(datetime.now(UTC), 9)
    records = q["query"]["bool"]["should"][1]["bool"]["filter"]
    assert set(records[0]["terms"]["rule.groups"]) == {"cybersentinel_switch", backup.GROUP}
    assert records[1] == {"range": {"rule.level": {"gte": 3}}}
    r = wazuh.normalise(_hit(1, "malware", datetime.now(UTC)))
    assert r["agent_name"] == "VEEAM01" and r["level"] == 12 and r["severity"] == "critical"
    assert r["raw"]["data"]["win"]["system"]["eventID"] == "41600"


def _store(db, rows):
    db.add_all([Alert(**wazuh.normalise(_hit(i, key, ts))) for i, (key, ts) in enumerate(rows)])
    db.commit()


def _named(key, name):
    """The same event for another job: a new entry in EVENTS."""
    event_id, message, rule_id = EVENTS[key]
    EVENTS[f"{key}:{name}"] = (event_id, re.sub(r"'[^']+'", f"'{name}'", message, count=1), rule_id)
    return f"{key}:{name}"


def test_page_findings_and_control(client, login_as, db):
    now = datetime.now(UTC)
    h = lambda n: now - timedelta(hours=n)   # noqa: E731
    weekly = _named("job_ok", "Old weekly")
    _store(db, [
        ("job_ok", h(1)), ("job_ok", h(25)), ("job_ok", h(49)),
        ("job_fail", h(2)), (_named("job_ok", "File servers"), h(26)),
        (weekly, h(100)), (weekly, h(112)), (weekly, h(124)),            # ran every 12 hours, then stopped
        ("task_fail", h(2)), ("task_ok", h(1)),
        ("point_deleted", h(3)), ("malware", h(4)), ("mfa_bad", h(5)), ("job_changed", h(6)),
        ("config_ok", h(7)), ("sure_ok", h(8)),
        ("repo_deleted", now - timedelta(days=40)),                       # outside every window
    ])
    login_as(["soc_analyst"])
    body = client.get("/api/v1/backup/summary").json()
    assert body["receiving"] and not body["silent"] and body["days"] == 7
    assert body["kpis"] == {"jobs": 3, "jobs_failed": 1, "jobs_warning": 0, "jobs_overdue": 1, "machines": 2,
                            "machines_failed": 1, "tamper": 1, "malware": 1, "restores": 0}
    assert [j["name"] for j in body["jobs"]] == ["File servers", "Old weekly", "Daily VMs"]
    failed = body["jobs"][0]
    assert failed["last_result"] == "failed" and failed["last_success"] is not None and failed["failed"] == 1 and failed["runs"] == 2
    assert body["jobs"][1]["overdue"] and not body["jobs"][2]["overdue"] and body["jobs"][2]["runs"] == 3
    assert [m["name"] for m in body["machines"]] == ["FS01", "DC01"] and body["machines"][0]["last_success"] is None
    assert {e["kind"] for e in body["tamper"]} == {"point_deleted", "malware"}
    deleted = next(e for e in body["tamper"] if e["kind"] == "point_deleted")
    assert deleted["user"] == "CORP\\tempadmin" and deleted["subject"] == "FS01" and deleted["server"] == "VEEAM01"
    assert {e["kind"] for e in body["changes"]} == {"login_fail", "job_changed"}
    assert sorted(e["label"] for e in body["failures"]) == ["Backup job failed", "Machine backup failed"]
    assert body["config_backup"]["last_result"] == "success" and body["restore_tests"]["runs"] == 1
    assert body["servers"][0]["name"] == "VEEAM01"
    assert client.get("/api/v1/backup/summary?days=1").json()["kpis"]["jobs"] == 2     # the weekly job is older
    assert client.get("/api/v1/backup/summary?days=90").status_code == 422

    found = backup.findings(db, now)
    assert sorted(f["code"] for f in found) == ["BK-01", "BK-02", "BK-03", "BK-05"]
    by = {f["code"]: f for f in found}
    assert "File servers" in by["BK-01"]["title"] and by["BK-01"]["severity"] == "high" and by["BK-01"]["link"] == "/backup"
    assert by["BK-02"]["severity"] == "critical" and by["BK-02"]["subject"] == "VEEAM01"
    assert by["BK-03"]["subject"] == "CORP\\tempadmin" and "restore point deleted" in by["BK-03"]["title"]
    assert "Old weekly" in by["BK-05"]["title"] and all(f["category"] == "Backup" and f["steps"] for f in found)
    control = next(c for c in compliance.assess(db, findings=found)["controls"] if c["id"] == "A.8.13")
    assert control["state"] == "gap" and control["link"] == "/backup"
    clean = next(c for c in compliance.assess(db, findings=[])["controls"] if c["id"] == "A.8.13")
    assert clean["state"] == "met"

    login_as(["ai_admin"])
    assert client.get("/api/v1/backup/summary").status_code == 403


def test_silent_backup_server(db):
    now = datetime.now(UTC)
    _store(db, [("job_ok", now - timedelta(hours=60)), ("job_ok", now - timedelta(hours=84)),
                ("job_ok", now - timedelta(hours=108)), ("config_fail", now - timedelta(hours=70))])
    s = backup.summary(db, now, 7)
    assert s["silent"] and s["kpis"]["jobs_overdue"] == 1
    found = backup.findings(db, now)
    assert sorted(f["code"] for f in found) == ["BK-04", "BK-06"]         # one finding for the silence, not one per job
    assert "48 hours" in found[0]["title"] or "48 hours" in found[1]["title"]


def test_page_before_any_event(client, login_as, db):
    login_as(["soc_analyst"])
    body = client.get("/api/v1/backup/summary").json()
    assert body["receiving"] is False and body["jobs"] == [] and body["kpis"]["jobs"] == 0 and body["config_backup"] is None
    assert backup.findings(db) == []
