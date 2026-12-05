# ruff: noqa: E501  (test data)
"""Module 8: FortiGate and Clear NDR connectors (read-only HTTPS polling of LAN devices), their Integrations cards,
the firewall plumbing and alert normalisation."""

from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import egress, incidents
from cybersentinel.connectors import clear_ndr, fortigate, lan
from cybersentinel.models import Alert, AlertSuppression, AuditLog, ConnectorStatus, Integration

from .test_ad import _next_code

H = {"X-CS-Request": "1"}


def _ns(dt: datetime) -> str:
    return str(int(dt.timestamp() * 1_000_000_000))


def test_targets_and_addresses():
    assert lan.parse_targets("172.16.30.1:8443, 172.16.30.2", 443) == [("172.16.30.1", 8443), ("172.16.30.2", 443)]
    for bad in ("fw.corp.example", "172.16.30.1:0", "172.16.30.1:99999"):
        with pytest.raises(ValueError):
            lan.parse_targets(bad, 443)
    assert lan.ip_allowed("10.1.2.3") and not lan.ip_allowed("8.8.8.8") and not lan.ip_allowed("172.31.10.5")
    assert lan.pin_key("172.16.30.169", 443) == "cert_172_16_30_169_443"


def test_fortigate_classification():
    now = datetime.now(UTC)
    ips = {"eventtime": _ns(now), "logid": "0419016384", "devname": "FGT-HQ", "srcip": "203.0.113.9", "dstip": "172.16.30.10",
           "dstport": 443, "attack": "Apache.Log4j.Error.Log.Remote.Code.Execution", "attackid": "51006", "severity": "critical",
           "action": "dropped", "sessionid": 7}
    r = fortigate.normalise("utm/ips", ips, "FGT-HQ")
    assert r["level"] == 10 and r["severity"] == "high" and r["rule_id"] == "fgt-ips-51006"       # blocked: high, not critical
    assert r["src_ip"] == "203.0.113.9" and r["agent_name"] == "FGT-HQ" and abs((r["ts"] - now).total_seconds()) < 1
    assert fortigate.normalise("utm/ips", {**ips, "action": "detected"}, "x")["level"] == 12     # let through: critical
    assert fortigate.normalise("utm/ips", {**ips, "severity": "medium"}, "x") is None            # below the chosen severity
    assert fortigate.normalise("utm/ips", {**ips, "severity": "medium"}, "x", "medium")["level"] == 6
    web = {"eventtime": _ns(now), "action": "blocked", "catdesc": "Phishing", "cat": 61, "hostname": "login-micros0ft.example", "srcip": "172.16.30.50"}
    assert fortigate.normalise("utm/webfilter", web, "x")["rule_id"] == "fgt-web-61"
    assert fortigate.normalise("utm/webfilter", {**web, "catdesc": "Advertising"}, "x") is None
    assert fortigate.normalise("utm/webfilter", {**web, "action": "passthrough"}, "x") is None
    vpn = {"date": now.strftime("%Y-%m-%d"), "time": now.strftime("%H:%M:%S"), "tz": "+0000", "action": "ssl-login-fail",
           "user": "alice", "remip": "198.51.100.7", "logid": "0101039426"}
    v = fortigate.normalise("event/vpn", vpn, "x")
    assert "authentication_failed" in v["rule_groups"] and v["src_ip"] == "198.51.100.7" and v["level"] == 5
    assert fortigate.normalise("event/vpn", {**vpn, "action": "tunnel-up"}, "x") is None
    adm = {"eventtime": _ns(now), "logdesc": "Admin login failed", "user": "admin", "srcip": "172.16.30.99"}
    assert fortigate.normalise("event/system", adm, "x")["rule_id"] == "fgt-admin-login-fail"
    assert fortigate.normalise("event/system", {**adm, "logdesc": "Object attribute configured"}, "x") is None
    av = {"eventtime": str(int(now.timestamp())), "virus": "EICAR_TEST_FILE", "virusid": 2172, "action": "blocked"}
    assert fortigate.normalise("utm/virus", av, "x")["level"] == 10
    assert fortigate._ms({"eventtime": "1723617231000"}) == 1723617231000


def test_clear_ndr_normalisation():
    doc = {"_id": "abc", "@timestamp": "2026-12-05T10:00:00.123Z", "event_type": "alert", "src_ip": "172.16.30.50",
           "src_port": 51000, "dest_ip": "203.0.113.5", "dest_port": 443, "proto": "TCP", "app_proto": "tls", "host": "probe1",
           "alert": {"signature": "ET MALWARE Cobalt Strike Beacon", "signature_id": 2032749, "severity": 1, "category": "A Network Trojan was detected",
                     "action": "allowed", "metadata": {"mitre_technique_id": ["T1071"], "mitre_tactic_name": ["Command_And_Control"]}},
           "payload": "AAAA"}
    r = clear_ndr.normalise(doc)
    assert r["external_id"] == "abc" and r["level"] == 10 and r["severity"] == "high" and r["rule_id"] == "sid-2032749"
    assert r["mitre_ids"] == ["T1071"] and r["agent_name"] == "probe1" and "payload" not in r["raw"]
    assert r["location"] == "172.16.30.50:51000 -> 203.0.113.5:443 TCP/tls"
    low = {**doc, "alert": {**doc["alert"], "severity": 3}}
    assert clear_ndr.normalise(low) is None and clear_ndr.normalise(low, 3)["level"] == 4
    assert clear_ndr.normalise({**doc, "event_type": "flow"}) is None


class FakeDevice:
    """A device answering the connector's GET requests (and recording them)."""

    def __init__(self, routes):
        self.routes, self.calls = routes, []

    def request(self, method, path, headers, body=None):
        assert method == "GET" and body is None          # read-only
        self.calls.append((path, headers))
        for prefix, fn in self.routes.items():
            if path.startswith(prefix):
                return fn(path)
        return 404, {}


def _setup(db, name, address, applied=True):
    st = {"address": address}
    if applied:
        st["firewall_targets"] = [list(x) for x in lan.parse_targets(address, 443)]
    db.add(Integration(name=name, enabled=True, settings=st, secret_fields=["api_token"]))
    db.commit()


def test_fortigate_poll_stores_alerts(db, monkeypatch):
    _setup(db, "fortigate", "172.16.30.1:8443")
    now = datetime.now(UTC)
    logs = {
        "utm/ips": [{"eventtime": _ns(now), "logid": "1", "attack": "Exploit", "attackid": 9, "severity": "high", "action": "detected",
                     "srcip": "203.0.113.9", "dstip": "172.16.30.10", "devname": "FGT"}],
        "event/vpn": [{"eventtime": _ns(now), "action": "ssl-login-fail", "user": "bob", "remip": "198.51.100.7"},
                      {"eventtime": _ns(now), "action": "tunnel-up", "user": "bob"}],
    }

    def log_route(path):
        kind = "/".join(path.split("?")[0].split("/")[5:7])
        assert "_metadata.timestamp" in path and "vdom=root" in path
        return 200, {"results": logs.get(kind, []), "completed": 100}
    dev = FakeDevice({"/api/v2/monitor/system/status": lambda p: (200, {"version": "v7.4.5", "serial": "FG100F", "results": {"hostname": "FGT-HQ", "model_name": "FortiGate 100F"}}),
                      "/api/v2/log/disk/": log_route})
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: dev)
    d = fortigate.poll(db, {"api_token": "t"})
    assert d["new_alerts"] == 2 and d["device"]["hostname"] == "FGT-HQ" and d["address"] == "172.16.30.1:8443"
    assert all(h["Authorization"] == "Bearer t" for _, h in dev.calls)
    rows = db.query(Alert).filter(Alert.source == "fortigate").all()
    assert {a.rule_id for a in rows} == {"fgt-ips-9", "fgt-vpn-login-fail"}
    assert d["cursors"]["event/vpn"] > 0
    assert fortigate.poll(db, {"api_token": "t"})["new_alerts"] == 0          # the same logs again: nothing new


def test_clear_ndr_poll_pages_and_cursor(db, monkeypatch):
    _setup(db, "clear_ndr", "172.16.30.169")
    now = datetime.now(UTC)
    docs = [{"_id": f"d{i}", "@timestamp": (now - timedelta(seconds=300 - i)).isoformat(), "event_type": "alert",
             "src_ip": "10.0.0.5", "dest_ip": "203.0.113.5", "alert": {"signature": f"sig {i}", "signature_id": i, "severity": 1 + i % 3}}
            for i in range(150)]

    def route(path):
        q = dict(x.split("=", 1) for x in path.split("?", 1)[1].split("&"))
        assert q["ordering"] == "%40timestamp"
        page, size = int(q["page"]), int(q["page_size"])
        chunk = docs[(page - 1) * size: page * size]
        return 200, {"count": len(docs), "next": "x" if page * size < len(docs) else None, "results": chunk}
    dev = FakeDevice({"/rest/rules/es/alerts_tail/": route})
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: dev)
    d = clear_ndr.poll(db, {"api_token": "tok"})
    assert d["alerts_read"] == 150 and d["new_alerts"] == 100                 # severity 1 and 2 kept, 3 left in Clear NDR
    assert all(h["Authorization"] == "Token tok" for _, h in dev.calls)
    assert d["cursor"] == int(datetime.fromisoformat(docs[-1]["@timestamp"]).timestamp() * 1000)
    db.add(ConnectorStatus(name="clear_ndr", detail=d, last_success=now))
    db.commit()
    clear_ndr.poll(db, {"api_token": "tok"})
    assert f"from_date={d['cursor']}" in dev.calls[-1][0]


def test_cards_address_mfa_and_firewall(client, login_as, db, monkeypatch):
    admin = login_as(["platform_admin"])
    cards = {c["name"]: c for c in client.get("/api/v1/integrations").json()["integrations"]}
    assert cards["fortigate"]["available"] and cards["clear_ndr"]["available"]
    assert any(f["key"] == "api_token" and f["secret"] for f in cards["fortigate"]["fields"])
    url = "/api/v1/integrations/fortigate/settings"
    assert client.put(url, headers=H, json={"values": {"address": "8.8.8.8"}, "code": _next_code(db, admin)}).status_code == 400
    assert client.put(url, headers=H, json={"values": {"address": "172.16.30.1:8443, 172.16.30.2, 172.16.30.3"}, "code": _next_code(db, admin)}).status_code == 400
    assert client.put(url, headers=H, json={"values": {"address": "172.16.30.1:8443"}}).status_code == 401      # no MFA code
    r = client.put(url, headers=H, json={"values": {"address": "172.16.30.1:8443", "vdom": "root"}, "code": _next_code(db, admin)})
    assert r.status_code == 200 and r.json()["firewall"]["in_sync"] is False
    assert db.query(AuditLog).filter(AuditLog.action == "integration.address_changed", AuditLog.outcome == "success").count() == 1
    # the host helper reads the wanted list and reports what it applied
    import io
    import sys
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert egress.main(["lan-targets", "fortigate"]) == 0
    assert out.getvalue().strip() == "172.16.30.1 8443"
    assert egress.main(["lan-applied", "fortigate", "172.16.30.1:8443", "8.8.8.8:443"]) == 0
    monkeypatch.undo()
    fw = client.get("/api/v1/integrations").json()["integrations"]
    fw = next(c for c in fw if c["name"] == "fortigate")["firewall"]
    assert fw["in_sync"] and fw["applied"] == ["172.16.30.1:8443"]                 # public address dropped
    login_as(["soc_analyst"])
    assert client.put(url, headers=H, json={"values": {"vdom": "x"}}).status_code == 403


def test_connection_test_waits_for_firewall_and_certificate(db, monkeypatch):
    _setup(db, "clear_ndr", "172.16.30.169", applied=False)
    monkeypatch.setattr("cybersentinel.vault.read_kv", lambda path: {})
    ok, msg, _ = clear_ndr.connection_test(db)
    assert not ok and "firewall" in msg
    r = db.get(Integration, "clear_ndr")
    r.settings = {**r.settings, "firewall_targets": [["172.16.30.169", 443]]}
    db.commit()
    monkeypatch.setattr(lan, "presented_fingerprint", lambda url, timeout=8: "ab" * 32)
    ok, msg, extra = clear_ndr.connection_test(db)
    assert not ok and "trust" in msg and extra["presented"] == {"cert_172_16_30_169_443": "ab" * 32}
    monkeypatch.setattr("cybersentinel.vault.read_kv", lambda path: {"cert_172_16_30_169_443": "ab" * 32, "api_token": "t"})
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: FakeDevice(
        {"/rest/rules/es/alerts_tail/": lambda p: (200, {"count": 1234, "results": []})}))
    ok, msg, _ = clear_ndr.connection_test(db)
    assert ok and "1,234 alerts" in msg


def test_suppression_per_source_and_incident_text(client, login_as, db):
    login_as(["soc_lead"])
    r = client.post("/api/v1/alerts/suppressions", headers=H,
                    json={"source": "fortigate", "rule_id": "fgt-web-61", "reason": "Lab phishing tests"})
    assert r.status_code == 201 and r.json()["source"] == "fortigate"
    assert db.query(AlertSuppression).filter(AlertSuppression.source == "fortigate").count() == 1
    assert client.post("/api/v1/alerts/suppressions", headers=H, json={"source": "nope", "rule_id": "1", "reason": "xxxxx"}).status_code == 422
    assert incidents.SOURCE_LABELS["clear_ndr"] == "Clear NDR"
