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


def _vpn_ok(user, remote, minutes=1):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    ok = fortigate.normalise("event/vpn", {"eventtime": str(int(t.timestamp() * 1e9)), "logid": "1", "devname": "ATH-FW-01",
                                           "action": "tunnel-up", "user": user, "remip": remote,
                                           "tunneltype": "ssl-tunnel", "sessionid": next(_n)}, "ATH-FW-01")
    ok.update(rule_id="fgt-vpn-login-ok", level=12, severity="critical")
    return ok


def test_vpn_login_after_failures_needs_check_unless_trusted_or_seen_before(db):
    from cybersentinel.models import Integration
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name="fortigate", last_success=now, detail={"snapshot": {"ipsec": [
        {"name": "HABTOORIMPZ", "peer": "94.57.99.173", "up": 1, "total": 1}]}}))
    lan.store_alerts(db, [_vpn_ok("Ashley.2664", "94.57.99.201")])
    db.commit()
    _run(db)
    inc = db.query(Incident).filter(Incident.rule == "high_level").one()
    assert inc.verdict == "check" and not inc.handled_auto                       # near a peer is not proof
    assert any("HABTOORIMPZ" in e["text"] for e in inc.verdict_evidence)
    db.add(Integration(name="fortigate", enabled=True, settings={"trusted_ranges": "94.57.99.0/24, bad"}, secret_fields=[]))
    db.commit()
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "expected" and inc.handled_auto and "94.57.99.0/24" in inc.verdict_reason
    # seen before from the same address (more than a day earlier) also counts
    lan.store_alerts(db, [_vpn_ok("Bob.1", "198.51.100.9", minutes=3 * 24 * 60), _vpn_ok("Bob.1", "198.51.100.9", minutes=2)])
    db.commit()
    ctx = verdict.Context(db, datetime.now(UTC))
    assert ctx.vpn_history({"Bob.1"}, "198.51.100.9", datetime.now(UTC) - timedelta(hours=24)) == ["Bob.1"]


def test_sensor_incident_split_keeps_the_lateral_movement_signal(db, monkeypatch):
    monkeypatch.setattr("cybersentinel.ndr_findings.dns_servers", lambda db: {"172.16.30.20", "172.16.30.40"})
    now = datetime.now(UTC)
    rows = [ndr("172.16.11.210", "172.16.30.51", "ET INFO SMB2 NT Create AndX Request For a DLL File - Possible Lateral Movement", "Lateral_Movement"),
            ndr("172.16.11.210", "172.16.30.51", "ET INFO Powershell Command With Encoded Argument Over SMB - Likely Lateral Movement", "Lateral_Movement"),
            ndr("172.16.30.40", "8.8.8.8", "ET INFO External IP Lookup Domain in DNS Lookup (ipinfo .io)", "Discovery", "dns"),
            ndr("172.16.9.60", "172.16.30.20", "ET INFO SMB2 NT Create AndX Request For a DLL File - Possible Lateral Movement", "Lateral_Movement")]
    lan.store_alerts(db, rows)
    old = Incident(title="Several attack stages on suricata", severity="high", status="new", rule="attack_chain",
                   dedup_key="attack_chain:suricata", code="EP-03", subject="suricata", summary="", agent_name="suricata",
                   mitre_ids=[], alert_count=4, first_seen=now, last_seen=now, created_by="system", created_at=now, updated_at=now)
    db.add(old)
    db.flush()
    from cybersentinel.models import Alert
    for a in db.query(Alert).all():
        db.add(IncidentAlert(incident_id=old.id, alert_id=a.id))
    db.commit()
    _run(db)
    db.refresh(old)
    assert old.status == "false_positive" and old.alert_count == 0 and "re-assigned" in old.resolution
    lat = db.query(Incident).filter(Incident.rule == "lateral_movement").one()          # only .210: .9.60 only reached a DC
    assert lat.agent_name == "172.16.11.210" and lat.code == "NET-17" and lat.alert_count == 2 and lat.severity == "high"
    assert lat.verdict == "check" and not lat.handled_auto and "172.16.30.51" in lat.title
    assert db.query(AuditLog).filter(AuditLog.action == "incident.split").count() == 1
