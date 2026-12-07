# ruff: noqa: E501  (test data)
"""Verdicts and the Needs-action queue: network alerts belong to the real host, blocked-only web threats are handled
automatically unless the same computer shows something else, VPN logins from a known site, the person's override."""

from datetime import UTC, datetime, timedelta

from cybersentinel import incidents, verdict
from cybersentinel.connectors import clear_ndr, fortigate, lan
from cybersentinel.models import AuditLog, ConnectorStatus, Endpoint, Incident, IncidentAlert

H = {"X-CS-Request": "1"}
_n = iter(range(1, 10_000))


def ndr(src, dst, sig, tactic, proto="smb", minutes=1, sensor="suricata"):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    i = next(_n)
    return clear_ndr.normalise({"_id": f"v{i}", "@timestamp": t.isoformat(), "event_type": "alert", "host": sensor,
                                "src_ip": src, "dest_ip": dst, "app_proto": proto,
                                "alert": {"signature": sig, "signature_id": 3000 + i, "severity": 2,
                                          "metadata": {"mitre_tactic_name": [tactic]}}})


def web(src, host, action="blocked", minutes=1):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    return fortigate.normalise("utm/webfilter", {"eventtime": str(int(t.timestamp() * 1e9)), "action": action,
                                                 "catdesc": "Malicious Websites", "cat": 26, "hostname": host,
                                                 "srcip": src, "dstip": "203.0.113.80", "policyid": 4,
                                                 "sessionid": next(_n)}, "ATH-FW-01")


def edr(host, ip):
    row = ndr(ip, "8.8.8.8", "x", "Execution")
    row.update(source="sentinelone", agent_name=host, agent_ip=ip, level=10, severity="high", rule_id="s1-threat",
               rule_description="Malicious process blocked", rule_groups=["sentinelone"], external_id=f"s1-{next(_n)}")
    return row


def _run(db):
    incidents.run(db)
    verdict.refresh(db, force=True)


def test_network_attack_chain_is_per_host_and_ignores_informational_signatures(db, monkeypatch):
    monkeypatch.setattr("cybersentinel.ndr_findings.dns_servers", lambda db: {"172.16.30.20", "172.16.30.40"})
    rows = [ndr("172.16.30.40", "8.8.8.8", "ET INFO External IP Lookup Domain in DNS Lookup (ipinfo .io)", "Discovery", "dns"),
            ndr("172.16.30.20", "8.8.8.8", "ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net", "Command_And_Control", "dns"),
            ndr("172.16.11.210", "172.16.30.51", "ET INFO SMB2 NT Create AndX Request For a DLL File - Possible Lateral Movement", "Lateral_Movement")]
    lan.store_alerts(db, rows)
    db.commit()
    incidents.run(db)
    assert db.query(Incident).filter(Incident.rule == "attack_chain").count() == 0          # no "suricata" incident
    lan.store_alerts(db, [ndr("172.16.11.210", "172.16.30.51", "ET EXPLOIT Something", "Execution"),
                          ndr("172.16.11.210", "172.16.30.51", "ET TROJAN Something", "Command_And_Control"),
                          ndr("172.16.11.210", "172.16.30.51", "ET MALWARE Other", "Persistence")])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "attack_chain").one()
    assert inc.agent_name == "172.16.11.210" and "Several attack stages on 172.16.11.210" == inc.title


def test_blocked_web_threat_is_handled_unless_the_pc_shows_more(db, client, login_as):
    lan.store_alerts(db, [web("172.16.11.38", h) for h in ("a.bad", "b.bad", "c.bad")]
                     + [web("172.16.11.84", h) for h in ("a.bad", "b.bad", "c.bad")])
    db.add(Endpoint(source="sentinelone", external_id="9", name="PC-84", ip="172.16.11.84", status="active",
                    updated_at=datetime.now(UTC), details={"last_user": "TADAWI\\nurse1"}))
    lan.store_alerts(db, [edr("PC-84", "172.16.11.84")])
    db.commit()
    _run(db)
    a = db.query(Incident).filter(Incident.subject == "172.16.11.38").one()
    b = db.query(Incident).filter(Incident.subject == "172.16.11.84").one()
    assert a.verdict == "expected" and a.handled_auto and "blocked every request" in a.handled_reason
    assert b.verdict == "likely" and not b.handled_auto
    assert any("PC-84" in e["text"] and "nurse1" in e["text"] for e in b.verdict_evidence)
    assert any(e["source"] == "SentinelOne" for e in b.verdict_evidence)
    assert db.query(AuditLog).filter(AuditLog.action == "incident.auto_handled").count() == 1
    assert incidents.open_count(db) == 2                # the SentinelOne threat is an incident of its own
    login_as(["soc_lead"])
    q = client.get("/api/v1/incidents/queue").json()
    assert q["needs_action"] == 2 and q["handled"] == 1
    assert [i["id"] for i in client.get("/api/v1/incidents?queue=handled").json()] == [a.id]
    r = client.post(f"/api/v1/incidents/{a.id}/needs-action", headers=H)
    assert r.status_code == 200 and not r.json()["handled_auto"]
    verdict.refresh(db, force=True)
    db.refresh(a)
    assert not a.handled_auto and a.handled_override and a.verdict == "expected"    # never handled again
    login_as(["soc_analyst"])
    assert client.post(f"/api/v1/incidents/{a.id}/needs-action", headers=H).status_code in (200, 403)


def test_vpn_login_from_a_known_site_and_superseded_sensor_incident(db):
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name="fortigate", last_success=now, detail={"snapshot": {"ipsec": [
        {"name": "HABTOORIMPZ", "peer": "94.57.99.173", "up": 1, "total": 1}]}}))
    t = now - timedelta(minutes=1)
    ok = fortigate.normalise("event/vpn", {"eventtime": str(int(t.timestamp() * 1e9)), "logid": "1", "devname": "ATH-FW-01",
                                           "action": "tunnel-up", "user": "Ashley.2664", "remip": "94.57.99.201",
                                           "tunneltype": "ssl-tunnel", "sessionid": next(_n)}, "ATH-FW-01")
    assert ok is not None
    ok.update(rule_id="fgt-vpn-login-ok", level=12, severity="critical")
    lan.store_alerts(db, [ok])
    old = Incident(title="Several attack stages on suricata", severity="high", status="new", rule="attack_chain",
                   dedup_key="attack_chain:suricata", code="EP-03", subject="suricata", summary="", agent_name="suricata",
                   mitre_ids=[], alert_count=1, first_seen=now, last_seen=now, created_by="system", created_at=now, updated_at=now)
    db.add(old)
    db.flush()
    lan.store_alerts(db, [ndr("172.16.30.40", "8.8.8.8", "ET INFO x", "Discovery", "dns")])
    db.flush()
    from cybersentinel.models import Alert
    db.add(IncidentAlert(incident_id=old.id, alert_id=db.query(Alert).filter(Alert.source == "clear_ndr").one().id))
    db.commit()
    _run(db)
    vpn_inc = db.query(Incident).filter(Incident.rule == "high_level").one()
    assert vpn_inc.verdict == "expected" and "HABTOORIMPZ" in vpn_inc.verdict_reason and "Ashley.2664" in vpn_inc.verdict_reason
    db.refresh(old)
    assert old.verdict == "false_positive" and old.handled_auto
