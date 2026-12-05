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
    assert incidents.run(db)["opened"] == 2                              # one per asset
    inc = db.query(Incident).filter(Incident.agent_name == "web-01").one()
    assert inc.rule == "known_bad_ip" and inc.src_ip == "192.0.2.9" and inc.alert_count == 1 and inc.severity == "high"
    assert "Spamhaus DROP" in inc.summary and inc.dedup_key == "known_bad_ip:web-01"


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


MISP = {"response": {"Attribute": [
    {"type": "ip-dst", "value": "198.51.100.77", "to_ids": True, "Event": {"info": "Phishing kit C2"}},
    {"type": "ip-src", "value": "10.1.2.3", "to_ids": True},
    {"type": "ip-dst", "value": "203.0.113.0/28", "to_ids": True},
    {"type": "domain", "value": "Evil.Example", "to_ids": True},
    {"type": "sha256", "value": "zz", "to_ids": True},
    {"type": "md5", "value": "0123456789abcdef0123456789abcdef", "to_ids": True},
    {"type": "ip-dst", "value": "198.51.100.78", "to_ids": False},
    {"type": "url", "value": "http://x", "to_ids": True}]}}


def test_misp_parser_keeps_ids_flagged_public_indicators():
    got = {(i["kind"], i["value"]) for i in intel.parse_misp(MISP)}
    assert got == {("ip", "198.51.100.77"), ("cidr", "203.0.113.0/28"), ("domain", "evil.example"),
                   ("md5", "0123456789abcdef0123456789abcdef")}
    assert intel.parse_misp({}) == [] and intel.parse_misp(None) == []


def test_misp_is_skipped_until_deployed(monkeypatch, tmp_path):
    from cybersentinel.config import get_settings
    s = get_settings()
    assert intel.misp_available() is False
    key = tmp_path / "k"
    key.write_text("abc")
    monkeypatch.setattr(s, "misp_url", "http://misp-web.invalid:8080")
    monkeypatch.setattr(s, "misp_key_file", str(key))
    assert intel.misp_available() is False   # host does not resolve: MISP not deployed yet
    monkeypatch.setattr(s, "misp_url", "http://localhost:8080")
    assert intel.misp_available() is True
    key.write_text("")
    assert intel.misp_available() is False


def test_misp_indicators_match_alerts(db, monkeypatch):
    monkeypatch.setattr(intel, "misp_available", lambda: True)
    monkeypatch.setattr(intel, "fetch_misp", lambda: intel.parse_misp(MISP))
    monkeypatch.setattr(feeds, "fetch_kev", lambda: [])
    monkeypatch.setattr(feeds, "fetch_nvd", lambda days: [])
    assert feeds.run_once()["misp"] == "ok (4 items)"
    wazuh.store_alerts(db, [hit(9, "198.51.100.77")])
    incidents.run(db)
    inc = db.query(Incident).one()
    assert inc.rule == "known_bad_ip" and "MISP" in inc.summary and "Phishing kit C2" in inc.summary
