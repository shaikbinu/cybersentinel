# ruff: noqa: E501
"""Endpoint Security page: agents of both sources, coverage, AD gaps and SentinelOne activity even without threats."""

from datetime import UTC, datetime, timedelta

from cybersentinel.connectors import ad
from cybersentinel.models import AuditLog, ConnectorStatus, Endpoint
from cybersentinel.routers.endpoints import os_family, version_key


def test_helpers():
    assert os_family("Microsoft Windows Server 2019 Standard 10.0.17763.9487") == os_family("Windows Server 2019 Standard 17763") == "Windows Server 2019 Standard"
    assert version_key("25.1.3.334") < version_key("25.1.4.434") and version_key("Wazuh v4.14.1") == (4, 14, 1)


def test_endpoint_summary_dashboard_and_ad_gaps(db, client, login_as):
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name="sentinelone", last_attempt=now, last_success=now,
                           detail={"threats_read": 0, "new_alerts": 0, "agents": 3, "console": "https://x.sentinelone.net",
                                   "reported": {"threats_30d": 0, "threats_all": 0, "star_30d": None, "star_error": "403"}}))
    rows = (("wazuh", "001", "srv-db", "Wazuh v4.14.1", "10.0.0.5", now), ("wazuh", "002", "PC-01", "Wazuh v4.14.1", "10.0.0.6", now),
            ("sentinelone", "a1", "PC-01.corp.example", "25.1.4.434", "10.0.0.6", now),
            ("sentinelone", "a2", "PC-02", "25.1.3.334", "169.254.3.4", now - timedelta(days=9)),
            ("sentinelone", "a3", "PC-02", "25.1.4.434", "10.0.0.8", now))
    for src, ext, name, ver, ip, seen in rows:
        db.add(Endpoint(source=src, external_id=ext, name=name, status="active", version=ver, ip=ip, os="Windows 11 Pro 26300",
                        groups=["Default site"], last_seen=seen, updated_at=now))
    ad.save_computers(db, [
        {"name": "pc-01.corp.example", "dn": "CN=PC-01,DC=corp", "uac": 4096, "os": "Windows 11 Pro", "last_logon": now - timedelta(days=2)},
        {"name": "pc-03.corp.example", "dn": "CN=PC-03,DC=corp", "uac": 4096, "os": "Windows 11 Pro", "last_logon": now - timedelta(days=3)},
        {"name": "old.corp.example", "dn": "CN=OLD,DC=corp", "uac": 4096, "os": "Windows 7", "last_logon": now - timedelta(days=300)},
        {"name": "off.corp.example", "dn": "CN=OFF,DC=corp", "uac": 4098, "os": "Windows 10", "last_logon": now}])
    db.commit()
    login_as(["soc_analyst"])
    d = client.get("/api/v1/endpoints/summary").json()
    s1 = next(c for c in d["connectors"] if c["source"] == "sentinelone")
    assert s1["state"] == "connected" and s1["agents"] == 3 and s1["stale"] == 1 and s1["threats"] == 0
    assert s1["outdated"] == 1 and s1["latest_version"] == "25.1.4.434" and s1["reported"]["threats_all"] == 0
    assert d["coverage"] == {"both": 1, "wazuh_only": ["srv-db"], "sentinelone_only": ["pc-02"]}
    assert d["tiles"]["hosts"] == 3 and d["tiles"]["offline"] == 1 and d["tiles"]["edr_coverage"] == 50 and d["tiles"]["edr_coverage_basis"] == "ad"
    assert d["breakdown"]["sentinelone"]["os"] == [{"value": "Windows 11 Pro", "count": 3}]
    kinds = {(x["kind"], x["name"]) for x in d["attention"]}
    assert {("duplicate", "PC-02"), ("offline", "PC-02"), ("no_address", "PC-02")} <= kinds
    assert d["ad"]["active"] == 2 and [x["name"] for x in d["ad"]["missing_sentinelone"]] == ["pc-03"]
    assert [x["name"] for x in d["ad"]["missing_wazuh"]] == ["pc-03"]
    r = client.get("/api/v1/endpoints/ad-gaps.csv?agent=sentinelone")
    assert r.status_code == 200 and "pc-03" in r.text and "pc-01" not in r.text
    assert db.query(AuditLog).filter(AuditLog.action == "endpoints.export").count() == 1
    # EP-06: in use (AD logon, or Wazuh agent seen) but no SentinelOne: high finding on Alerts
    assert [m["name"] for m in d["missing_edr"]] == ["pc-03", "srv-db"]
    f = [x for x in client.get("/api/v1/alerts/queue").json()["findings"] if x["code"] == "EP-06"]
    assert {x["subject"] for x in f} == {"pc-03", "srv-db"} and all(x["severity"] == "high" for x in f)


def test_every_sentinelone_threat_opens_a_high_incident(db, client, login_as):
    from cybersentinel import incidents
    from cybersentinel.connectors import lan
    from cybersentinel.connectors import sentinelone as s1
    from cybersentinel.models import Incident
    now = datetime.now(UTC)
    t = {"id": "t9", "threatInfo": {"threatName": "pup.exe", "classification": "PUA", "confidenceLevel": "suspicious",
                                    "mitigationStatus": "mitigated", "createdAt": now.isoformat()},
         "agentRealtimeInfo": {"agentComputerName": "WS-9"}, "agentDetectionInfo": {}}
    lan.store_alerts(db, [s1.normalise(t)])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).one()
    assert inc.severity == "high" and inc.code == "EP-05" and "WS-9" in inc.title
    login_as(["soc_analyst"])
    d = client.get("/api/v1/endpoints/summary").json()
    assert d["open_incidents"][0]["code"] == "EP-05" and d["top_alerts"][0]["host"] == "WS-9"


def test_endpoint_monitoring_findings(db, client, login_as):
    from cybersentinel.connectors import sentinelone as s1
    from cybersentinel.models import Alert
    from cybersentinel.routers.endpoints import endpoint_findings
    now = datetime.now(UTC)
    old = now - timedelta(days=20)
    assert s1.agent_details({"machineType": "Server", "mitigationMode": "detect", "operationalState": "na"})["mitigation_mode"] == "detect"
    rows = [("sentinelone", "s1", "SRV-APP", "Windows Server 2019 Standard", "25.1.4", "10.0.0.10", now, {"machine_type": "server", "mitigation_mode": "detect"}),
            ("sentinelone", "s2", "PC-01", "Windows 11 Pro", "24.2.1", "10.0.0.11", old, {"machine_type": "laptop"}),
            ("sentinelone", "s3", "SRV-OLD", "Windows Server 2016", "25.1.4", "10.0.0.12", old, {"machine_type": "server"}),
            ("wazuh", "w1", "DC01", "Microsoft Windows Server 2019", "Wazuh v4.14.1", "10.0.0.2", old, {})]
    for src, ext, name, os_, ver, ip, seen, det in rows:
        db.add(Endpoint(source=src, external_id=ext, name=name, status="disconnected" if src == "wazuh" else "active", os=os_, version=ver,
                        ip=ip, groups=[], last_seen=seen, updated_at=now, details=det))
    ad.save_computers(db, [{"name": "dc01.corp.example", "dn": "CN=DC01,DC=corp", "uac": 532480, "primary_group": 516, "os": "Windows Server", "last_logon": now}])
    db.add(Alert(source="fortigate", external_id="f1", ts=now, severity="medium", level=5, rule_id="x", rule_description="x",
                 rule_groups=[], mitre_ids=[], mitre_tactics=[], src_ip="10.0.0.99", raw={}))
    db.commit()
    f = endpoint_findings(db, now)
    codes = {(x["code"], x["subject"]) for x in f}
    assert ("EP-07", "SRV-APP") in codes                  # Detect only
    assert ("EP-08", "SRV-OLD") in codes and ("EP-08", "DC01") in codes and ("EP-10", "DC01") in codes
    assert ("EP-09", "1 workstation(s)") in codes and ("EP-11", "1 address(es)") in codes
    assert any(x["code"] == "EP-12" and "behind" in x["title"] for x in f)
    assert next(x for x in f if x["code"] == "EP-10")["severity"] == "high"
    login_as(["soc_analyst"])
    assert {"EP-07", "EP-08", "EP-10"} <= {x["code"] for x in client.get("/api/v1/alerts/queue").json()["findings"]}
