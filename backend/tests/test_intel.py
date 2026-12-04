# ruff: noqa: E501
import json
from datetime import UTC, datetime, timedelta

from cybersentinel import feeds, incidents, intel
from cybersentinel.connectors import wazuh
from cybersentinel.models import FeedStatus, Incident, Indicator

FEODO = [{"ip_address": "198.51.100.23", "port": 443, "malware": "QakBot", "status": "online"},
         {"ip_address": "10.0.0.1", "port": 80, "malware": "x"}, {"ip_address": "not-an-ip"},
         {"ip_address": "203.0.113.50", "port": 8080, "malware": "<script>Emotet‮"}]
DROP = "\n".join([json.dumps({"cidr": "192.0.2.0/24", "sblid": "SBL1", "rir": "ripencc"}),
                  json.dumps({"cidr": "10.0.0.0/8", "sblid": "SBL2"}), json.dumps({"cidr": "garbage"}),
                  json.dumps({"type": "metadata", "timestamp": 1, "size": 3, "records": 3})])


def hit(i, ip, agent="web-01", level=7, minutes=1):
    return wazuh.normalise({"_index": "wazuh-alerts-4.x-2026.12.04", "_id": f"t{i}", "_source": {
        "timestamp": (datetime.now(UTC) - timedelta(minutes=minutes)).isoformat(),
        "rule": {"id": "31101", "level": level, "description": "Web server 400 error", "groups": ["web", "accesslog"]},
        "agent": {"id": "001", "name": agent}, "data": {"srcip": ip}}})


def seed_indicators(db):
    intel.store(db, "feodo", intel.parse_feodo(FEODO))
    intel.store(db, "spamhaus_drop", intel.parse_drop(DROP))
    db.commit()


def test_parsers_keep_only_valid_public_addresses():
    f = intel.parse_feodo(FEODO)
    assert [i["value"] for i in f] == ["198.51.100.23", "203.0.113.50"]
    assert all(i["severity"] == "critical" and "‮" not in i["description"] for i in f)
    assert [i["value"] for i in intel.parse_drop(DROP)] == ["192.0.2.0/24"]


def test_matcher_handles_ips_networks_and_junk(db):
    seed_indicators(db)
    m = intel.Matcher.load(db)
    assert m.match("198.51.100.23").source == "feodo"
    assert m.match("192.0.2.77").value == "192.0.2.0/24"
    assert m.match("8.8.8.8") is None and m.match("nonsense") is None and m.match(None) is None


def test_known_bad_ip_opens_an_incident_even_below_level_12(db):
    seed_indicators(db)
    wazuh.store_alerts(db, [hit(1, "192.0.2.9"), hit(2, "192.0.2.9", "web-02"), hit(3, "8.8.8.8")])
    assert incidents.run(db)["opened"] == 1
    inc = db.query(Incident).one()
    assert inc.rule == "known_bad_ip" and inc.src_ip == "192.0.2.9" and inc.alert_count == 2 and inc.severity == "high"
    assert "Spamhaus DROP" in inc.summary


def test_intel_summary_and_lookup(db, client, login_as):
    seed_indicators(db)
    wazuh.store_alerts(db, [hit(1, "198.51.100.23", level=8), hit(2, "198.51.100.23", minutes=3)])
    db.commit()
    login_as(["soc_analyst"])
    s = client.get("/api/v1/intel/summary").json()
    assert s["indicators"]["abuse.ch Feodo Tracker"] >= 1 and s["indicators"]["Spamhaus DROP"] == 1
    assert s["matches"][0]["ip"] == "198.51.100.23" and s["matches"][0]["alerts"] == 2 and s["matches"][0]["severity"] == "critical"
    r = client.get("/api/v1/intel/indicators", params={"q": "192.0.2.200"}).json()
    assert r[0]["value"] == "192.0.2.0/24"


def test_indicator_feeds_are_off_until_approved(monkeypatch):
    called = []
    monkeypatch.setattr(feeds, "fetch_kev", lambda: [])
    monkeypatch.setattr(feeds, "fetch_nvd", lambda days: [])
    monkeypatch.setattr(feeds, "_get_text", lambda url: called.append(url) or "[]")
    res = feeds.run_once()
    assert set(res) == {"cisa_kev", "nvd"} and called == []


def test_indicator_feeds_run_when_enabled(db, monkeypatch):
    from cybersentinel.config import get_settings
    monkeypatch.setattr(get_settings(), "feed_indicators", True)
    monkeypatch.setattr(feeds, "fetch_kev", lambda: [])
    monkeypatch.setattr(feeds, "fetch_nvd", lambda days: [])
    monkeypatch.setattr(feeds, "_get_text", lambda url: json.dumps(FEODO) if "feodo" in url else DROP)
    res = feeds.run_once()
    assert res["feodo"].startswith("ok") and res["spamhaus_drop"] == "ok (1 items)"
    assert db.query(Indicator).count() >= 2
    assert {r.source for r in db.query(FeedStatus)} >= {"feodo", "spamhaus_drop"}
