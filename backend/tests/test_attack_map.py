"""Attack map: internet sources by country, from the source's own country or the offline address database."""

from datetime import UTC, datetime, timedelta

from cybersentinel import attack_map, geo
from cybersentinel.connectors import fortigate, lan
from cybersentinel.models import ConnectorStatus

_n = iter(range(1, 10_000))


def vpn_fail(remip, country=None, minutes=5):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    e = {"eventtime": str(int(t.timestamp() * 1e9)), "logid": "0101039426", "devname": "ATH-FW-01",
         "action": "ssl-login-fail", "user": "admin", "remip": remip, "sessionid": next(_n)}
    if country:
        e["srccountry"] = country
    return fortigate.normalise("event/vpn", e, "ATH-FW-01")


def m365_fail(ip, country):
    t = datetime.now(UTC) - timedelta(minutes=3)
    i = next(_n)
    return {"source": "m365", "external_id": f"signin:{i}", "ts": t, "level": 5, "severity": "medium",
            "rule_id": "m365-signin-50126", "rule_description": "Microsoft 365 sign-in failed",
            "rule_groups": ["m365", "signin", "authentication_failed"], "mitre_ids": [], "mitre_tactics": [],
            "agent_id": None, "agent_name": None, "agent_ip": None, "src_ip": ip, "location": None,
            "raw": {"country": country, "errorCode": 50126}}


def test_offline_lookup():
    assert geo.country_of_ip("8.8.8.8") == "US" and geo.country_of_ip("172.16.30.195") is None
    assert geo.country_of_ip("not-an-ip") is None and geo.country_of_ip("2001:4860::1") is None
    assert geo.code_of("Russian Federation") == "RU" and geo.code_of("Korea, Republic of") == "KR"
    assert geo.code_of("ae") == "AE" and geo.code_of("Reserved") is None


def test_map_counts_internet_sources_by_country(db, client, login_as):
    lan.store_alerts(db, [vpn_fail("77.88.8.8", "Russian Federation") for _ in range(3)]
                     + [vpn_fail("8.8.8.8"), vpn_fail("172.16.11.5"), vpn_fail("77.88.8.1", minutes=30 * 60)]
                     + [m365_fail("1.1.1.1", "AU")])
    db.add(ConnectorStatus(name="fortigate", last_success=datetime.now(UTC), detail={"snapshot": {"denied": {
        "source_countries": [{"value": "China", "count": 40}, {"value": "Reserved", "count": 9}]}}}))
    db.commit()
    m = attack_map.build(db, datetime.now(UTC))
    by = {c["code"]: c for c in m["countries"]}
    assert by["RU"]["count"] == 3 and by["RU"]["addresses"] == 1 and by["RU"]["by"] == {"VPN sign-in failures": 3}
    assert by["US"]["count"] == 1                          # no srccountry: from the offline database
    assert by["AU"]["by"] == {"Microsoft 365 sign-ins": 1}
    assert by["CN"]["by"] == {"Blocked by firewall (last hour)": 40}
    assert m["countries"][0]["code"] == "CN" and m["total"] == 45 and m["unknown"] == 0   # internal and old left out
    login_as(["soc_lead"])
    body = client.get("/api/v1/dashboard/overview").json()
    assert body["threat_origins"][0]["code"] == "CN" and body["attack_map"]["total"] == 45
    assert body["threat_origins"][0]["n3"] == "156"
