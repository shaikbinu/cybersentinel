# ruff: noqa: E501
from datetime import UTC, datetime, timedelta

from cybersentinel import cli, incidents
from cybersentinel.connectors import wazuh
from cybersentinel.models import AuditLog, Incident

H = {"X-CS-Request": "1"}
_n = iter(range(1, 10_000))


def hit(rule, level, agent, minutes=1, groups=("syslog",), srcip=None, tactics=(), mitre=()):
    src = {"timestamp": (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat(),
           "rule": {"id": rule, "level": level, "description": f"Rule {rule}", "groups": list(groups)},
           "agent": {"id": "001", "name": agent}}
    if tactics or mitre:
        src["rule"]["mitre"] = {"id": list(mitre) or ["T1000"], "tactic": list(tactics)}
    if srcip:
        src["data"] = {"srcip": srcip}
    return wazuh.normalise({"_index": "wazuh-alerts-4.x-2026.12.04", "_id": f"i{next(_n)}", "_source": src})


def test_level_12_opens_one_incident_and_repeats_join_it(db):
    wazuh.store_alerts(db, [hit("100", 12, "web-01", m) for m in (5, 4, 3)] + [hit("200", 11, "web-01")])
    r = incidents.run(db)
    assert r["opened"] == 1
    inc = db.query(Incident).one()
    assert inc.severity == "critical" and inc.alert_count == 3 and inc.agent_name == "web-01" and inc.status == "new"
    assert incidents.run(db) == {"opened": 0, "extended": 0, "alerts_checked": 4}
    wazuh.store_alerts(db, [hit("100", 13, "web-01", 0)])
    assert incidents.run(db)["extended"] == 1
    db.refresh(inc)
    assert inc.alert_count == 4 and db.query(Incident).count() == 1
    assert db.query(AuditLog).filter(AuditLog.action == "incident.create").count() == 1


def test_below_level_12_needs_a_correlation_rule(db):
    wazuh.store_alerts(db, [hit("5710", 10, h, groups=("sshd", "authentication_failed"), srcip="203.0.113.7") for h in ("a", "b")])
    assert incidents.run(db)["opened"] == 0
    wazuh.store_alerts(db, [hit("5710", 10, "c", groups=("sshd", "authentication_failed"), srcip="203.0.113.7")])
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "password_spray").one()
    assert inc.src_ip == "203.0.113.7" and inc.alert_count == 3 and inc.severity == "high"
    assert db.query(Incident).filter(Incident.rule == "spread").count() == 0  # alerts already belong to the spray incident


def test_attack_chain_and_spread(db):
    wazuh.store_alerts(db, [hit("92000", 8, "ws-07", tactics=("Execution",)), hit("92001", 8, "ws-07", tactics=("Persistence",)),
                            hit("92002", 9, "ws-07", tactics=("Defense Evasion",)), hit("92003", 9, "ws-07", tactics=("Discovery",))])
    wazuh.store_alerts(db, [hit("87105", 10, h) for h in ("h1", "h2", "h3")])
    incidents.run(db)
    rules = {i.rule: i for i in db.query(Incident)}
    assert rules["attack_chain"].severity == "critical" and rules["attack_chain"].alert_count == 4
    assert rules["spread"].alert_count == 3


def test_suppressed_alerts_never_open_incidents(db):
    wazuh.store_alerts(db, [hit("204", 12, "tsh-ntd"), hit("5108", 12, "tsh-ntd")])
    assert incidents.run(db)["opened"] == 0


def test_closed_incident_is_not_reopened_by_the_same_alerts(db, client, login_as):
    wazuh.store_alerts(db, [hit("100", 12, "web-01")])
    incidents.run(db)
    iid = db.query(Incident).one().id
    login_as(["soc_analyst"])
    assert client.patch(f"/api/v1/incidents/{iid}", json={"status": "resolved"}, headers=H).status_code == 400
    r = client.patch(f"/api/v1/incidents/{iid}", json={"status": "false_positive", "resolution": "Patch test run"}, headers=H)
    assert r.status_code == 200 and r.json()["closed_at"]
    incidents.run(db)
    assert db.query(Incident).count() == 1
    wazuh.store_alerts(db, [hit("100", 12, "web-01", 0)])
    incidents.run(db)
    assert db.query(Incident).count() == 2  # a new occurrence after closing is a new incident


def test_triage_api_is_audited_and_permission_checked(db, client, login_as):
    wazuh.store_alerts(db, [hit("100", 12, "web-01")])
    incidents.run(db)
    iid = db.query(Incident).one().id
    login_as(["customer_viewer"], username="viewer")
    assert client.get("/api/v1/incidents").json()[0]["id"] == iid
    assert client.patch(f"/api/v1/incidents/{iid}", json={"status": "acknowledged"}, headers=H).status_code == 403
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["soc_analyst"], username="ana")
    r = client.patch(f"/api/v1/incidents/{iid}", json={"status": "investigating", "assignee": "ana"}, headers=H)
    assert r.status_code == 200 and r.json()["assignee"] == "ana"
    assert client.patch(f"/api/v1/incidents/{iid}", json={"assignee": "nobody"}, headers=H).status_code == 400
    assert client.post(f"/api/v1/incidents/{iid}/notes", json={"text": "Checked the host, isolating."}, headers=H).status_code == 201
    d = client.get(f"/api/v1/incidents/{iid}").json()
    assert len(d["alerts"]) == 1 and [n["kind"] for n in d["notes"]] == ["system", "assign", "status", "note"]
    actions = [a.action for a in db.query(AuditLog).order_by(AuditLog.id)]
    assert "incident.update" in actions and "incident.note" in actions
    body = client.get("/api/v1/dashboard/overview").json()
    assert {k["key"]: k["value"] for k in body["kpis"]}["open_incidents"] == 1
    assert body["incidents"][0]["asset"] == "web-01"
    assert client.get("/api/v1/incidents?state=closed").json() == []
    assert client.get("/api/v1/incidents/rules").json()["min_level"] == 12


def test_platform_admin_sees_no_incidents(client, login_as):
    login_as(["platform_admin"])
    assert client.get("/api/v1/incidents").status_code == 403
    body = client.get("/api/v1/dashboard/overview").json()
    assert {k["key"]: k["value"] for k in body["kpis"]}["open_incidents"] is None


def test_cli_runs_incidents(db, capsys):
    wazuh.store_alerts(db, [hit("100", 12, "web-01")])
    db.commit()
    assert cli.main(["incidents"]) == 0
    assert "'opened': 1" in capsys.readouterr().out
