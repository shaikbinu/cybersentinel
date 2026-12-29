# ruff: noqa: E501
"""Asset register and asset page: one record per computer, merged from agents, Active Directory and the network."""

from datetime import UTC, datetime, timedelta

from cybersentinel.connectors import ad, fortigate, lan
from cybersentinel.models import Endpoint, Incident, Kev, Vulnerability


def _web(src, n):
    t = datetime.now(UTC) - timedelta(minutes=5)
    return fortigate.normalise("utm/webfilter", {"eventtime": str(int(t.timestamp() * 1e9)), "action": "blocked",
                                                 "catdesc": "Malicious Websites", "cat": 26, "hostname": "x.bad",
                                                 "srcip": src, "dstip": "203.0.113.80", "policyid": 4,
                                                 "sessionid": 900_000 + n}, "FW-01")


def test_register_merges_the_sources_and_one_asset_shows_everything(db, client, login_as):
    now = datetime.now(UTC)
    for src, ext, name, ip, os_, seen, det in (
            ("wazuh", "001", "srv-db", "10.0.0.5", "Windows Server 2022 Standard", now, {}),
            ("wazuh", "002", "PC-01", "10.0.0.6", "Windows 11 Pro", now, {}),
            ("sentinelone", "a1", "PC-01.corp.example", "10.0.0.6", "Windows 11 Pro", now - timedelta(days=9),
             {"last_user": "CORP\\jdoe", "mitigation_mode": "detect"})):
        db.add(Endpoint(source=src, external_id=ext, name=name, status="active", version="1", ip=ip, os=os_, groups=[],
                        last_seen=seen, updated_at=now, details=det))
    ad.save_computers(db, [
        {"name": "pc-01.corp.example", "dn": "CN=PC-01,DC=corp", "uac": 4096, "os": "Windows 11 Pro", "last_logon": now - timedelta(days=2)},
        {"name": "pc-03.corp.example", "dn": "CN=PC-03,DC=corp", "uac": 4096, "os": "Windows 11 Pro", "last_logon": now - timedelta(days=3)},
        {"name": "srv-app.corp.example", "dn": "CN=SRV-APP,DC=corp", "uac": 4096, "os": "Windows Server 2019", "last_logon": now - timedelta(days=1)},
        {"name": "old.corp.example", "dn": "CN=OLD,DC=corp", "uac": 4096, "os": "Windows 7", "last_logon": now - timedelta(days=300)}])
    db.add(Vulnerability(source="wazuh", agent_id="001", host="srv-db", cve="CVE-2026-0001", severity="critical",
                         package="openssl", updated_at=now))
    db.add(Kev(cve="CVE-2026-0001"))
    db.add(Incident(title="10.0.0.6 reached a malicious site", severity="high", status="new", rule="web_threat",
                    dedup_key="web_threat:10.0.0.6", code="NET-02", subject="10.0.0.6", src_ip="10.0.0.6",
                    agent_name="10.0.0.6", summary="", mitre_ids=[], alert_count=1, first_seen=now, last_seen=now,
                    created_by="system", created_at=now, updated_at=now))
    lan.store_alerts(db, [_web("10.0.0.6", 1), _web("10.0.0.98", 2), *(_web("10.0.0.99", 10 + n) for n in range(12))])
    db.commit()
    login_as(["soc_analyst"])
    d = client.get("/api/v1/endpoints/assets").json()
    by = {a["name"]: a for a in d["assets"]}
    assert set(by) == {"srv-db", "srv-app", "pc-01", "pc-03", "10.0.0.99"}      # not the stale directory object, not the quiet address
    srv = by["srv-db"]
    assert srv["kind"] == "server" and srv["vulns"] == {"critical": 1, "high": 0, "exploited": 1, "total": 1}
    assert "No SentinelOne agent" in srv["gaps"] and any("Not in Active Directory" in g for g in srv["gaps"])
    pc = by["pc-01"]
    assert pc["open_incidents"] == 1 and pc["alerts_7d"] == 1 and pc["last_user"] == "CORP\\jdoe"
    assert any("SentinelOne agent silent for 9 days" in g for g in pc["gaps"]) and any("Detect only" in g for g in pc["gaps"])
    assert not any("Wazuh" in g for g in pc["gaps"])
    assert by["pc-03"]["gaps"] == ["No SentinelOne agent"]                      # Wazuh is expected on servers only
    assert by["srv-app"]["kind"] == "server" and by["srv-app"]["gaps"] == ["No Wazuh agent", "No SentinelOne agent"]
    unk = by["10.0.0.99"]
    assert unk["kind"] == "unknown device" and unk["alerts_7d"] == 12 and unk["gaps"] == []
    tiles = d["tiles"]
    assert tiles["assets"] == 5 and tiles["unknown"] == 1 and tiles["unknown_quiet"] == 1 and tiles["with_gaps"] == 4
    assert tiles["with_open_incidents"] == 1
    assert d["assets"][0]["name"] == "pc-01"                                    # open incidents first

    one = client.get("/api/v1/endpoints/assets/PC-01").json()
    assert one["asset"]["name"] == "pc-01" and [i["code"] for i in one["incidents"]] == ["NET-02"]
    assert one["alerts"][0]["source"] == "fortigate" and one["alerts"][0]["count"] == 1 and one["backup"] is None
    v = client.get("/api/v1/endpoints/assets/srv-db").json()["vulnerabilities"]
    assert v[0]["cve"] == "CVE-2026-0001" and v[0]["exploited"]
    assert client.get("/api/v1/endpoints/assets/10.0.0.99").json()["asset"]["kind"] == "unknown device"
    assert client.get("/api/v1/endpoints/assets/10.0.0.98").json()["asset"]["alerts_7d"] == 1   # still opens by address
    assert client.get("/api/v1/endpoints/assets/nope").status_code == 404
    login_as(["platform_admin"])
    assert client.get("/api/v1/endpoints/assets").status_code == 403
