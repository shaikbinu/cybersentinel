# ruff: noqa: E501
import json
from datetime import UTC, datetime, timedelta

from cybersentinel import ai, ai_risk, alert_facts, incidents
from cybersentinel.connectors import wazuh
from cybersentinel.models import AuditLog, Incident

H = {"X-CS-Request": "1"}
_n = iter(range(1, 10_000))
SHA = "a" * 64


def sysmon(agent="TSH-FILESRV01", minutes=1, rule="61640", name="explorer.exe", **eventdata):
    """A stock Wazuh 'Suspicious Process' alert on a Sysmon process-creation event, as the indexer returns it."""
    ev = {"image": f"C:\\\\Windows\\\\{name}", "commandLine": f"C:\\\\Windows\\\\{name}", "user": "TSH\\j.smith",
          "parentImage": "C:\\\\Windows\\\\System32\\\\userinit.exe", "integrityLevel": "Medium", "logonId": "0x3e7",
          "hashes": f"SHA1=AB12,MD5=CD34,SHA256={SHA.upper()},IMPHASH=00", **eventdata}
    src = {"timestamp": (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat(),
           "rule": {"id": rule, "level": 12, "description": f"Sysmon - Suspicious Process - {name}",
                    "groups": ["sysmon", "sysmon_process-anomalies"], "mitre": {"id": ["T1055"], "tactic": ["Defense Evasion"]}},
           "agent": {"id": "019", "name": agent},
           "data": {"win": {"system": {"providerName": "Microsoft-Windows-Sysmon", "eventID": "1",
                                       "channel": "Microsoft-Windows-Sysmon/Operational",
                                       "message": "\"Process Create:\r\nRuleName: -\r\nImage: C:\\Windows\\explorer.exe\""},
                            "eventdata": ev}}}
    return wazuh.normalise({"_index": "wazuh-alerts-4.x-2026.12.20", "_id": f"s{next(_n)}", "_source": src})


def _alert(db, row):
    wazuh.store_alerts(db, [row])
    from cybersentinel.models import Alert
    return db.query(Alert).order_by(Alert.id.desc()).first()


def _texts(d, weight):
    return [c["text"] for c in d["checks"] if c["weight"] == weight]


def test_a_started_program_is_described_from_the_stored_event(db):
    d = alert_facts.describe(_alert(db, sysmon()))
    assert d["event"] == "Sysmon event 1: a program was started"
    fields = {f["label"]: f["value"] for f in d["fields"]}
    assert fields["Program"] == "C:\\Windows\\explorer.exe" and fields["Started by"] == "C:\\Windows\\System32\\userinit.exe"
    assert fields["Run as"] == "TSH\\j.smith" and fields["SHA256"] == SHA and "logonId" not in json.dumps(fields)
    assert d["message"].startswith("Process Create: RuleName: - Image:")
    assert d["why"][0] == 'Wazuh rule 61640 matched this event: "Sysmon - Suspicious Process - explorer.exe" (level 12).'
    assert any("goes by the program's name" in w for w in d["why"]) and any("fixed label of the rule" in w for w in d["why"])
    assert _texts(d, "for") == []
    assert _texts(d, "against") == ["explorer.exe ran from its own Windows folder (C:\\Windows\\explorer.exe).",
                                    "It was started by userinit.exe, which normally starts explorer.exe."]


def test_fixed_checks_point_to_an_attack_only_on_facts(db):
    fake = alert_facts.describe(_alert(db, sysmon(image="C:\\\\Users\\\\Public\\\\explorer.exe", parentImage="C:\\\\Windows\\\\System32\\\\cmd.exe",
                                                  user="NT AUTHORITY\\SYSTEM")))
    bad = _texts(fake, "for")
    assert any("borrowed system name" in t for t in bad) and any("folder that malware often uses" in t for t in bad)
    assert any("started by cmd.exe, which does not normally start explorer.exe" in t for t in bad)
    assert any("ran as SYSTEM" in t for t in bad) and _texts(fake, "against") == []

    macro = alert_facts.describe(_alert(db, sysmon(name="powershell.exe", image="C:\\\\Windows\\\\System32\\\\WindowsPowerShell\\\\v1.0\\\\powershell.exe",
                                                   parentImage="C:\\\\Program Files\\\\Microsoft Office\\\\WINWORD.EXE",
                                                   commandLine="powershell -w hidden -enc " + "QUJD" * 20)))
    assert any("winword.exe" in t and "malicious document" in t for t in _texts(macro, "for"))
    assert any("hides or downloads" in t for t in _texts(macro, "for"))

    window = alert_facts.describe(_alert(db, sysmon(parentImage="C:\\\\Windows\\\\System32\\\\svchost.exe",
                                                    commandLine="C:\\\\Windows\\\\explorer.exe /factory,{75dff2b7-6936-4c06-a8bb-676a7b00b24b} -Embedding")))
    assert any("Windows itself uses to open a folder window" in t for t in _texts(window, "against")) and _texts(window, "for") == []

    bare = alert_facts.describe(_alert(db, sysmon(parentImage="-", commandLine="")))
    assert _texts(bare, "neutral") == ["The event names neither the starting program nor the command line."]


def test_failed_logons_and_other_sources_are_described_too(db):
    src = {"timestamp": datetime.now(UTC).isoformat(),
           "rule": {"id": "60204", "level": 10, "description": "Multiple Windows Logon Failures", "groups": ["windows"],
                    "frequency": 8, "timeframe": 240},
           "agent": {"id": "019", "name": "TSH-FILESRV01"},
           "data": {"win": {"system": {"providerName": "Microsoft-Windows-Security-Auditing", "eventID": "4625", "channel": "Security"},
                            "eventdata": {"targetUserName": "svc_backup", "targetDomainName": "TSH", "logonType": "3", "ipAddress": "-",
                                          "status": "0xC000006D", "subStatus": "0xC0000071", "workstationName": "TSH-APP02"}}}}
    d = alert_facts.describe(_alert(db, wazuh.normalise({"_index": "w", "_id": "l1", "_source": src})))
    fields = {f["label"]: f["value"] for f in d["fields"]}
    assert d["event"] == "Windows event 4625: a logon failed" and fields["Account"] == "svc_backup"
    assert fields["Kind of logon"] == "3: over the network (file share, remote management)"
    assert fields["Result"] == "0xc000006d: bad user name or password" and fields["Detail"] == "0xc0000071: the password has expired"
    assert "From address" not in fields and "8 matching events within 240 seconds" in d["why"][1]
    assert any("the password has expired" in t for t in _texts(d, "against"))

    plain = {"timestamp": datetime.now(UTC).isoformat(), "rule": {"id": "5710", "level": 10, "description": "sshd: no such user"},
             "agent": {"id": "002", "name": "web-01"}, "data": {"srcip": "203.0.113.7", "srcuser": "admin"},
             "full_log": "Dec 20 08:37:01 web-01 sshd[1]: Invalid user admin from 203.0.113.7 " + "x" * 2000}
    d = alert_facts.describe(_alert(db, wazuh.normalise({"_index": "w", "_id": "l2", "_source": plain})))
    assert d["event"] is None and d["fields"] == [{"label": "srcip", "value": "203.0.113.7"}, {"label": "srcuser", "value": "admin"}]
    assert d["message"].startswith("Dec 20 08:37:01 web-01 sshd") and len(d["message"]) == alert_facts.MAX_MESSAGE and d["checks"] == []

    nothing = {"timestamp": datetime.now(UTC).isoformat(), "rule": {"id": "100", "level": 12, "description": "Rule 100"},
               "agent": {"id": "002", "name": "web-01"}}
    a = _alert(db, wazuh.normalise({"_index": "w", "_id": "l3", "_source": nothing}))
    assert alert_facts.brief(a) is None and "carries no event details" in alert_facts.describe(a)["why"][-1]


def test_incident_shows_the_event_and_the_ai_is_given_it(db, client, login_as):
    wazuh.store_alerts(db, [sysmon(minutes=3), sysmon(minutes=2)])
    incidents.run(db)
    inc = db.query(Incident).one()
    login_as(["soc_analyst"], username="ana")
    d = client.get(f"/api/v1/incidents/{inc.id}").json()
    assert [a["source"] for a in d["alerts"]] == ["wazuh", "wazuh"] and d["earlier"] == []
    assert d["alerts"][0]["detail"]["fields"][0] == {"label": "Program", "value": "C:\\Windows\\explorer.exe"}
    assert [x["key"] for x in d["decisions"]] == ["true_positive", "benign", "false_positive"]

    text, _ = ai.incident_prompt(db, inc)
    data = json.loads(text.split("<incident_data>\n", 1)[1].split("\n</incident_data>", 1)[0])
    recorded = data["alerts_newest_first"][0]["recorded"]
    assert recorded["event"] == "Sysmon event 1: a program was started"
    assert recorded["fields"]["Started by"] == "C:\\Windows\\System32\\userinit.exe"
    assert recorded["fixed_checks"][1] == "points away from an attack: It was started by userinit.exe, which normally starts explorer.exe."
    assert data["earlier_decisions"] == []
    assert '"recorded"' in ai_risk.SYSTEM and '"recorded"' in ai.SYSTEM_INCIDENT and ai_risk.basis(inc).endswith(":e1")


def test_the_decision_is_recorded_and_remembered_for_the_next_incident(db, client, login_as):
    wazuh.store_alerts(db, [sysmon(minutes=5)])
    incidents.run(db)
    first = db.query(Incident).one()
    login_as(["soc_analyst"], username="ana")
    url = f"/api/v1/incidents/{first.id}"
    assert client.patch(url, json={"disposition": "false_positive"}, headers=H).status_code == 400          # the reason is required
    assert client.patch(url, json={"disposition": "harmless", "resolution": "RDP logon"}, headers=H).status_code == 422
    r = client.patch(url, json={"disposition": "benign", "resolution": "Admin RDP logon, started by userinit.exe"}, headers=H)
    assert r.status_code == 200, r.text
    got = r.json()
    assert (got["status"], got["disposition"], got["disposition_by"]) == ("resolved", "benign", "ana") and got["closed_at"]
    notes = client.get(url).json()["notes"]
    assert notes[-1]["text"] == "Decision: Benign. Admin RDP logon, started by userinit.exe"
    log = db.query(AuditLog).filter(AuditLog.action == "incident.update").one()
    assert log.details == {"decision": [None, "benign"], "status": ["new", "resolved"]}

    r = client.patch(url, json={"disposition": "false_positive", "resolution": "Rule goes by name only"}, headers=H)   # changed mind
    assert (r.json()["status"], r.json()["disposition"]) == ("false_positive", "false_positive")
    r = client.patch(url, json={"status": "investigating"}, headers=H)                                          # reopened
    assert (r.json()["status"], r.json()["disposition"], r.json()["closed_at"]) == ("investigating", None, None)
    r = client.patch(url, json={"status": "false_positive", "resolution": "Rule goes by name only"}, headers=H)   # the older way
    assert (r.json()["disposition"], r.json()["disposition_by"]) == ("false_positive", "ana")

    wazuh.store_alerts(db, [sysmon(minutes=0)])
    incidents.run(db)
    second = db.query(Incident).order_by(Incident.id.desc()).first()
    assert second.id != first.id and second.status == "new"
    earlier = client.get(f"/api/v1/incidents/{second.id}").json()["earlier"]
    assert [(e["id"], e["decision"], e["by"], e["reason"]) for e in earlier] == [(first.id, "false_positive", "ana", "Rule goes by name only")]
    text, _ = ai.incident_prompt(db, second)
    data = json.loads(text.split("<incident_data>\n", 1)[1].split("\n</incident_data>", 1)[0])
    assert data["earlier_decisions"][0]["incident"] == f"#{first.id}" and data["earlier_decisions"][0]["decision"] == "false_positive"
    assert client.get(url).json()["earlier"] == []                     # an open incident is not an earlier decision
