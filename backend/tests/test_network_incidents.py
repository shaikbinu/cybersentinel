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
