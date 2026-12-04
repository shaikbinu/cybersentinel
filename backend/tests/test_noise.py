# ruff: noqa: E501
from datetime import UTC, datetime, timedelta

from cybersentinel import cli
from cybersentinel.connectors import wazuh
from cybersentinel.models import AuditLog

H = {"X-CS-Request": "1"}


def hit(i, rule, level, agent, groups=("syslog",)):
    return {"_index": "wazuh-alerts-4.x-2026.12.04", "_id": f"n{i}", "_source": {
        "timestamp": (datetime.now(UTC) - timedelta(minutes=i)).isoformat(),
        "rule": {"id": rule, "level": level, "description": f"Rule {rule}", "groups": list(groups)},
        "agent": {"id": "001", "name": agent}}}


def seed(db):
    rows = [hit(i, "203", 9, "tsh-ntd", ("wazuh", "agent_flooding")) for i in range(5)]
    rows += [hit(10 + i, "61104", 10, "MIMSYSRDP2") for i in range(3)]
    rows += [hit(20, "5712", 10, "web-01", ("sshd", "authentication_failures"))]
    wazuh.store_alerts(db, [wazuh.normalise(h) for h in rows])
    wazuh.set_status(db, detail={})


def test_default_agent_health_rules_are_suppressed_but_counted(db, client, login_as):
    seed(db)
    login_as(["soc_analyst"])
    body = client.get("/api/v1/dashboard/overview").json()
    kpi = {k["key"]: k["value"] for k in body["kpis"]}
    assert kpi["alerts_24h"] == 4 and body["suppressed_24h"] == 5
    assert all("203" != a["rule_id"] for a in body["recent_alerts"])
    noise = client.get("/api/v1/alerts/noise").json()
    assert noise["total"] == 9 and noise["suppressed"] == 5
    top = noise["top_rules"][0]
    assert top["rule_id"] == "203" and top["suppressed"] is True and top["count"] == 5
    assert noise["agent_health"][0]["agent"] == "tsh-ntd"


def test_suppression_add_remove_is_audited_and_needs_permission(db, client, login_as):
    seed(db)
    login_as(["soc_analyst"])
    r = client.post("/api/v1/alerts/suppressions", json={"rule_id": "61104", "agent_name": "MIMSYSRDP2", "reason": "Known noisy RDP host"}, headers=H)
    assert r.status_code == 403
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["soc_lead"], username="lead")
    r = client.post("/api/v1/alerts/suppressions", json={"rule_id": "61104", "agent_name": "MIMSYSRDP2", "reason": "Known noisy RDP host"}, headers=H)
    assert r.status_code == 201, r.text
    sid = r.json()["id"]
    assert r.json()["matched_24h"] == 3
    assert client.post("/api/v1/alerts/suppressions", json={"rule_id": "61104", "agent_name": "MIMSYSRDP2", "reason": "again!"}, headers=H).status_code == 409
    assert client.post("/api/v1/alerts/suppressions", json={"reason": "nothing to match"}, headers=H).status_code == 400
    kpi = {k["key"]: k["value"] for k in client.get("/api/v1/dashboard/overview").json()["kpis"]}
    assert kpi["alerts_24h"] == 1
    assert client.delete(f"/api/v1/alerts/suppressions/{sid}", headers=H).status_code == 204
    kpi = {k["key"]: k["value"] for k in client.get("/api/v1/dashboard/overview").json()["kpis"]}
    assert kpi["alerts_24h"] == 4
    actions = [a.action for a in db.query(AuditLog).order_by(AuditLog.id)]
    assert "alerts.suppression.add" in actions and "alerts.suppression.remove" in actions


def test_rule_group_suppression(db, client, login_as):
    seed(db)
    login_as(["soc_lead"])
    r = client.post("/api/v1/alerts/suppressions", json={"rule_group": "syslog", "reason": "Test group rule"}, headers=H)
    assert r.json()["matched_24h"] == 3
    sup = client.get("/api/v1/alerts/suppressions").json()
    assert {s["rule_id"]: s["category"] for s in sup if s["created_by"] == "system"} == {
        "202": "agent_health", "203": "agent_health", "204": "agent_health", "5108": "agent_health",
        "60602": "operational", "61110": "operational"}


def test_operational_errors_are_demoted_by_default(db, client, login_as):
    wazuh.store_alerts(db, [wazuh.normalise(hit(i, "61110", 10, "MIMSYSRDP2", ("windows", "system_error"))) for i in range(4)]
                       + [wazuh.normalise(hit(9, "60602", 9, "TSH-HV03", ("windows", "windows_application")))])
    wazuh.set_status(db, detail={})
    login_as(["soc_analyst"])
    body = client.get("/api/v1/dashboard/overview").json()
    assert body["recent_alerts"] == [] and body["suppressed_24h"] == 5
    ops = client.get("/api/v1/alerts/noise").json()["operational"]
    assert {(o["rule_id"], o["agent"], o["count"]) for o in ops} == {("61110", "MIMSYSRDP2", 4), ("60602", "TSH-HV03", 1)}


def test_security_findings_are_never_suppressed(db, client, login_as):
    tagged = hit(1, "61110", 10, "MIMSYSRDP2", ("windows", "system_error"))
    tagged["_source"]["rule"]["mitre"] = {"id": ["T1562"]}
    wazuh.store_alerts(db, [wazuh.normalise(tagged), wazuh.normalise(hit(2, "5712", 10, "web-01", ("sshd", "authentication_failures")))])
    wazuh.set_status(db, detail={})
    login_as(["soc_lead"])
    r = client.post("/api/v1/alerts/suppressions", json={"rule_id": "5712", "reason": "Trying to hide brute force"}, headers=H)
    assert r.status_code == 201 and r.json()["matched_24h"] == 0
    body = client.get("/api/v1/dashboard/overview").json()
    assert {a["rule_id"] for a in body["recent_alerts"]} == {"61110", "5712"} and body["suppressed_24h"] == 0
    assert "authentication_failures" in client.get("/api/v1/alerts/noise").json()["protected_groups"]


def test_platform_admin_cannot_read_noise(client, login_as):
    login_as(["platform_admin"])
    assert client.get("/api/v1/alerts/noise").status_code == 403


def test_cli_noise_prints_table(db, capsys):
    seed(db)
    assert cli.main(["noise", "--hours", "24"]) == 0
    out = capsys.readouterr().out
    assert "5 suppressed" in out and "tsh-ntd" in out and "61104" in out
