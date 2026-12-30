# ruff: noqa: E501  (test data)
"""Known-bad addresses seen by the firewall: one incident per asset, low while everything was blocked; clean-up of
incidents opened one per address; agent health messages never open incidents; the Network Security page."""

import json
from datetime import UTC, datetime, timedelta

from cybersentinel import incidents, intel
from cybersentinel.connectors import fortigate, lan, wazuh
from cybersentinel.models import Alert, AuditLog, Incident, IncidentAlert

DROP = "\n".join(json.dumps({"cidr": c, "sblid": f"SBL{i}"}) for i, c in enumerate(("45.88.186.0/24", "147.90.219.0/24")))
_n = iter(range(1, 10_000))


def _seed(db):
    intel.store(db, "spamhaus_drop", intel.parse_drop(DROP))
    db.commit()


def ips(src, action="dropped", dst="172.16.101.10", minutes=1):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    return fortigate.normalise("utm/ips", {"eventtime": str(int(t.timestamp() * 1e9)), "logid": "0419016384",
                                           "devname": "ATH-FW-01", "srcip": src, "dstip": dst, "dstport": 443,
                                           "attack": "Port.Scan", "attackid": str(next(_n)), "severity": "high",
                                           "action": action, "sessionid": next(_n)}, "ATH-FW-01", "medium")


def test_blocked_scanners_make_one_low_incident_per_asset(db):
    _seed(db)
    lan.store_alerts(db, [ips(f"45.88.186.{i}") for i in range(1, 8)] + [ips(f"147.90.219.{i}") for i in range(1, 6)])
    db.commit()
    assert incidents.run(db)["opened"] == 1
    inc = db.query(Incident).one()
    assert inc.severity == "low" and inc.agent_name == "ATH-FW-01" and inc.alert_count == 12 and inc.src_ip is None
    assert "12 addresses" in inc.title and "all blocked" in inc.title and "blocked every one" in inc.summary
    # One listed address gets through: the same incident becomes high and says so
    lan.store_alerts(db, [ips("45.88.186.50", action="detected", minutes=0)])
    db.commit()
    assert incidents.run(db)["extended"] == 1
    db.refresh(inc)
    assert inc.severity == "high" and "NOT blocked" in inc.summary and "all blocked" not in inc.title


def test_internal_host_connecting_out_to_a_listed_address_is_high(db):
    _seed(db)
    lan.store_alerts(db, [ips("172.16.101.55", action="dropped", dst="147.90.219.36")])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).one()
    assert inc.severity == "high" and "147.90.219.36" in inc.title and "connected out to 147.90.219.36" in inc.summary


def test_incidents_opened_per_address_are_merged_with_an_audit_entry(db):
    _seed(db)
    lan.store_alerts(db, [ips(f"45.88.186.{i}") for i in range(1, 5)])
    db.commit()
    now = datetime.now(UTC)
    alerts = db.query(Alert).order_by(Alert.id).all()
    for a in alerts:                                     # the way earlier versions opened them: one per address
        inc = Incident(title=f"Known malicious address {a.src_ip} seen on ATH-FW-01", severity="high", status="new",
                       rule="known_bad_ip", dedup_key=f"known_bad_ip:{a.src_ip}", summary="x", agent_name="ATH-FW-01",
                       src_ip=a.src_ip, mitre_ids=[], alert_count=1, first_seen=a.ts, last_seen=a.ts,
                       created_by="system", created_at=now, updated_at=now)
        db.add(inc)
        db.flush()
        db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
    db.commit()
    r = incidents.run(db)
    assert r["merged"] == 3 and r["opened"] == 0
    open_ = db.query(Incident).filter(Incident.status == "new").all()
    assert len(open_) == 1 and open_[0].alert_count == 4 and open_[0].severity == "low"
    assert open_[0].dedup_key == "known_bad_ip:ATH-FW-01"
    closed = db.query(Incident).filter(Incident.status == "resolved").all()
    assert len(closed) == 3 and all(f"#{open_[0].id}" in c.resolution for c in closed)
    assert db.query(AuditLog).filter(AuditLog.action == "incident.merge").count() == 1
    assert "merged" not in incidents.run(db)                      # done once


def test_agent_health_messages_do_not_open_incidents_and_old_ones_close(db):
    src = {"timestamp": datetime.now(UTC).isoformat(), "agent": {"id": "004", "name": "ITSVR"},
           "rule": {"id": "594", "level": 12, "groups": ["ossec", "syscheck", "syscheck_registry"],
                    "description": "The maximum limit of registry values monitored has been reached. At this moment there are 100000 registry values and the limit is 100000."}}
    wazuh.store_alerts(db, [wazuh.normalise({"_index": "wazuh-alerts-4.x-2026.12.05", "_id": "h1", "_source": src})])
    db.commit()
    now = datetime.now(UTC)
    a = db.query(Alert).one()
    old = Incident(title="registry limit on ITSVR", severity="critical", status="new", rule="high_level",
                   dedup_key="high_level:594:ITSVR", summary="x", agent_name="ITSVR", mitre_ids=[], alert_count=1,
                   first_seen=a.ts, last_seen=a.ts, created_by="system", created_at=now, updated_at=now)
    db.add(old)
    db.flush()
    db.add(IncidentAlert(incident_id=old.id, alert_id=a.id))
    db.commit()
    r = incidents.run(db)
    assert r["opened"] == 0 and r["closed"] == 1
    db.refresh(old)
    assert old.status == "resolved" and "health" in old.resolution
    assert db.query(AuditLog).filter(AuditLog.action == "incident.auto_close").count() == 1


def test_network_security_summary(db, client, login_as):
    _seed(db)
    lan.store_alerts(db, [ips("45.88.186.7"), ips("45.88.186.7", minutes=2), ips("198.51.100.4", action="detected")])
    db.commit()
    login_as(["soc_analyst"])
    s = client.get("/api/v1/network/summary").json()
    assert s["totals"]["fortigate"]["alerts"] == 3 and s["totals"]["fortigate"]["blocked"] == 2
    top = s["talkers"][0]
    assert top["ip"] == "45.88.186.7" and top["count"] == 2 and top["listed_by"] == "Spamhaus DROP"
    assert {d["source"] for d in s["devices"]} == {"fortigate", "clear_ndr"}
    assert len(s["recent"]) == 3 and sum(x["blocked"] for x in s["recent"]) == 2


def vpn(src, action="ssl-login-fail", user="postmaster", minutes=1):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    return fortigate.normalise("event/vpn", {"eventtime": str(int(t.timestamp() * 1e9)), "logid": "0101039426",
                                             "devname": "ATH-FW-01", "action": action, "user": user, "remip": src,
                                             "srccountry": "Netherlands", "tunneltype": "ssl-web",
                                             "sessionid": next(_n)}, "ATH-FW-01")


def test_vpn_brute_force_from_listed_addresses_is_medium_until_a_login_succeeds(db):
    _seed(db)
    lan.store_alerts(db, [vpn("45.88.186.7", minutes=m) for m in (5, 4, 3)] + [vpn("147.90.219.36", user="oracle")])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).one()
    assert inc.severity == "medium" and "none succeeded" in inc.title
    assert "4 failed sign-in(s) from 2 listed address(es)" in inc.summary and "Successful logins from these addresses: none seen" in inc.summary
    assert "postmaster" not in inc.title + inc.summary
    # The same address signs in: kept as a level 12 alert (failures before it), and the incident turns high
    ok = fortigate.keep_successes(db, [vpn("45.88.186.7", action="tunnel-up", minutes=0)])
    assert len(ok) == 1 and "after 3 failed login(s)" in ok[0]["rule_description"]
    routine = fortigate.keep_successes(db, [vpn("198.51.100.9", action="tunnel-up")])        # routine login: a record only
    assert [(r["rule_id"], r["level"], r["severity"]) for r in routine] == [(fortigate.VPN_SEEN, 3, "low")]
    lan.store_alerts(db, ok)
    db.commit()
    incidents.run(db)
    db.refresh(inc)
    assert inc.severity == "high" and "successful login" in inc.title and "SUCCESSFUL LOGIN from 45.88.186.7" in inc.summary


def test_incident_shows_fortigate_steps_and_gives_them_to_the_ai(db, client, login_as):
    from cybersentinel import ai
    _seed(db)
    lan.store_alerts(db, [vpn("45.88.186.7"), ips("147.90.219.4")])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).one()
    login_as(["soc_analyst"])
    d = client.get(f"/api/v1/incidents/{inc.id}").json()
    ids = [p["id"] for p in d["playbooks"]]
    assert ids == ["fgt_sslvpn_bruteforce", "fgt_inbound_known_bad"]
    assert any("login-attempt-limit" in s for s in d["playbooks"][0]["steps"])
    prompt, _ = ai.incident_prompt(db, inc)
    assert "recommended_steps" in prompt and "login-attempt-limit" in prompt


def test_kev_context_only_when_vendor_is_in_the_incident():
    from cybersentinel import ai
    from cybersentinel.knowledge import Hit
    fortios = Hit("kev", "CVE-2024-21762", "CVE-2024-21762 · Fortinet FortiOS Out-of-Bound Write Vulnerability", "Fortinet FortiOS. ...", 0.6)
    other = Hit("kev", "CVE-2026-1", "CVE-2026-1 · Acme Widgetserver Command Injection", "Acme Widgetserver. ...", 0.6)
    text = "known malicious addresses seen on ath-fw-01 ssl vpn login failed fortigate"
    assert ai._kev_applies(fortios, text) and not ai._kev_applies(other, text)


def test_detection_events_show_fields_and_vpn_stats(db, client, login_as):
    lan.store_alerts(db, [vpn("45.88.186.7"), vpn("45.88.186.7", user="oracle", minutes=2), vpn("147.90.219.36", user="沈从诫", minutes=3)])
    db.commit()
    login_as(["soc_analyst"])
    r = client.get("/api/v1/network/events", params={"source": "fortigate", "rule_id": "fgt-vpn-login-fail"}).json()
    assert r["total"] == 3 and r["distinct_sources"] == 2 and r["successes"] == 0
    assert r["top_countries"] == [{"value": "Netherlands", "count": 3}]
    assert {u["value"] for u in r["top_users"]} == {"postmaster", "oracle", "沈从诫"}
    e = r["events"][0]
    assert e["direction"] == "inbound" and e["src_ip"] == "45.88.186.7" and e["user"] == "postmaster" and e["rule"] == "SSL VPN login failed"
    assert client.get("/api/v1/network/events", params={"source": "wazuh", "rule_id": "x"}).status_code == 422


def web(host, src="172.16.101.60", action="blocked", minutes=1):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    return fortigate.normalise("utm/webfilter", {"eventtime": str(int(t.timestamp() * 1e9)), "action": action,
                                                 "catdesc": "Malicious Websites", "cat": 26, "hostname": host,
                                                 "srcip": src, "dstip": "203.0.113.80", "policyid": 4,
                                                 "sessionid": next(_n)}, "ATH-FW-01")


def test_malicious_web_sites_per_internal_host(db):
    lan.store_alerts(db, [web("fr4.speedstream.live", minutes=m) for m in (1, 2)])
    db.commit()
    assert incidents.run(db)["opened"] == 0                     # one blocked site: an alert, not an incident
    from cybersentinel.routers.system import _grouped_alerts
    found = _grouped_alerts(db, datetime.now(UTC) - timedelta(hours=24))
    row = next(r for r in found if r["rule_id"] == "fgt-web-26")
    assert row["agent"] == "172.16.101.60" and row["count"] == 2
    assert row["rule"] == "172.16.101.60 tried to reach 1 site(s) rated Malicious Websites, all blocked by ATH-FW-01"
    lan.store_alerts(db, [web("e3.bmtr.org"), web("bad.example")])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "web_threat").one()
    assert inc.severity == "medium" and "3 malicious sites (all blocked)" in inc.title and inc.agent_name == "172.16.101.60"
    lan.store_alerts(db, [web("e3.bmtr.org", action="passthrough", minutes=0)])
    db.commit()
    incidents.run(db)
    db.refresh(inc)
    assert inc.severity == "high" and "reached a malicious site" in inc.title
