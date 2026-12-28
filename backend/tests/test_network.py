# ruff: noqa: E501  (test data)
"""Module 8: FortiGate and Clear NDR connectors (read-only HTTPS polling of LAN devices), their Integrations cards,
the firewall plumbing and alert normalisation."""

from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import egress, incidents
from cybersentinel.connectors import clear_ndr, fortigate, lan
from cybersentinel.connectors.wazuh import NotJson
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
    ok = fortigate.normalise("utm/webfilter", {**web, "action": "passthrough"}, "x")                # let through
    assert ok["level"] == 10 and "allowed" in ok["rule_groups"] and ok["rule_id"] == "fgt-webok-61"
    vpn = {"date": now.strftime("%Y-%m-%d"), "time": now.strftime("%H:%M:%S"), "tz": "+0000", "action": "ssl-login-fail",
           "user": "alice", "remip": "198.51.100.7", "logid": "0101039426"}
    v = fortigate.normalise("event/vpn", vpn, "x")
    assert "authentication_failed" in v["rule_groups"] and v["src_ip"] == "198.51.100.7" and v["level"] == 5
    assert fortigate.normalise("event/vpn", {**vpn, "action": "tunnel-down"}, "x") is None
    assert "alice" not in v["rule_description"] and v["raw"]["user"] == "alice"                 # user names are data
    assert fortigate.normalise("event/vpn", {**vpn, "action": "tunnel-up"}, "x")["rule_id"] == fortigate.VPN_OK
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
        kind = path.split("?")[0].removeprefix("/api/v2/log/disk/")
        kind = kind if "/" in kind else f"utm/{kind}"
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
    old = [{"_id": "old", "@timestamp": (now - timedelta(hours=20)).isoformat(), "event_type": "alert",
            "alert": {"signature": "yesterday", "signature_id": 9, "severity": 1}}]
    ms = lambda d: int(datetime.fromisoformat(d["@timestamp"]).timestamp() * 1000)  # noqa: E731

    def route(path):
        q = dict(x.split("=", 1) for x in path.split("?", 1)[1].split("&"))
        if "ordering" in q:
            assert q["ordering"] == "%40timestamp"
        lo, hi = int(q["from_date"]), int(q["to_date"])
        sel = [d for d in old + docs if lo <= ms(d) <= hi][::-1]           # newest first: order must not matter
        page, size = int(q["page"]), int(q["page_size"])
        chunk = sel[(page - 1) * size: page * size]
        return 200, {"count": len(sel), "next": "x" if page * size < len(sel) else None, "results": chunk}
    dev = FakeDevice({"/rest/rules/es/alerts_tail/": route})
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: dev)
    d = clear_ndr.poll(db, {"api_token": "tok"})
    assert d["alerts_read"] == 1 and d["new_alerts"] == 1                    # 40 slices = the first 10 h of the day
    assert d["catching_up"] and d["backfilled"]
    assert all(h["Authorization"] == "Token tok" for _, h in dev.calls)
    assert d["day_total"] == 151
    for _ in range(5):
        if not d["catching_up"]:
            break
        db.merge(ConnectorStatus(name="clear_ndr", detail=d, last_success=now))
        db.commit()
        d = clear_ndr.poll(db, {"api_token": "tok"})
    assert not d["catching_up"] and db.query(Alert).filter(Alert.source == "clear_ndr").count() == 101
    db.merge(ConnectorStatus(name="clear_ndr", detail=d, last_success=now))
    db.commit()
    d2 = clear_ndr.poll(db, {"api_token": "tok"})
    assert d2["new_alerts"] == 0 and d2["alerts_read"] > 0                    # overlap re-read, nothing stored twice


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

    page = b"<!DOCTYPE html><html><head><title>Clear NDR</title></head><body><div id=root></div></body></html>"

    def html(p):
        raise NotJson(200, "text/html; charset=utf-8", "", page)
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: FakeDevice(
        {"/rest/rules/es/alerts_tail/": html, "/rest/": lambda p: (200, {"rules": "x", "appliances": "y"})}))
    ok, msg, _ = clear_ndr.connection_test(db)
    assert not ok and "web page instead of the API" in msg and 'HTTP 200' in msg and '"Clear NDR"' in msg
    assert "API root /rest/: HTTP 200, JSON (rules, appliances)" in msg

    def login(p):
        raise NotJson(302, "text/html", "/accounts/login/?next=/rest/", b"")
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: FakeDevice(
        {"/rest/": login}))
    ok, msg, _ = clear_ndr.connection_test(db)
    assert not ok and "login page" in msg and "redirect to /accounts/login/" in msg


def test_clear_ndr_api_path_behind_sso(db, monkeypatch):
    _setup(db, "clear_ndr", "172.16.30.169")
    r = db.get(Integration, "clear_ndr")
    r.settings = {**r.settings, "api_path": "cs-rest"}
    db.commit()
    monkeypatch.setattr("cybersentinel.vault.read_kv", lambda path: {"cert_172_16_30_169_443": "ab" * 32, "api_token": "t"})
    monkeypatch.setattr(lan, "presented_fingerprint", lambda url, timeout=8: "ab" * 32)
    dev = FakeDevice({"/cs-rest/rules/es/alerts_tail/": lambda p: (200, {"count": 5, "results": []})})
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: dev)
    ok, msg, _ = clear_ndr.connection_test(db)
    assert ok and "5 alerts" in msg, msg
    assert dev.calls[0][0].startswith("/cs-rest/rules/es/alerts_tail/?")
    assert clear_ndr.api_base("") == "/rest/" and clear_ndr.api_base("/a/../b/") == "/rest/"
    assert clear_ndr.api_base("x y") == "/rest/" and clear_ndr.api_base("/cs-rest/") == "/cs-rest/"


def test_not_json_error_text():
    e = NotJson(502, "text/html", "", b"<html><title>502 Bad Gateway</title><body><h1>502 Bad Gateway</h1> nginx</body></html>")
    assert e.html and e.title == "502 Bad Gateway" and "HTTP 502" in str(e) and "nginx" in str(e)
    assert "empty body" in str(NotJson(200, "", "", b""))


def test_suppression_per_source_and_incident_text(client, login_as, db):
    login_as(["soc_lead"])
    r = client.post("/api/v1/alerts/suppressions", headers=H,
                    json={"source": "fortigate", "rule_id": "fgt-web-61", "reason": "Lab phishing tests"})
    assert r.status_code == 201 and r.json()["source"] == "fortigate"
    assert db.query(AlertSuppression).filter(AlertSuppression.source == "fortigate").count() == 1
    assert client.post("/api/v1/alerts/suppressions", headers=H, json={"source": "nope", "rule_id": "1", "reason": "xxxxx"}).status_code == 422
    assert incidents.SOURCE_LABELS["clear_ndr"] == "Clear NDR"


def _threat(i: int, when: datetime, confidence="malicious", status="not_mitigated", verdict="undefined"):
    return {"id": f"t{i}", "threatInfo": {"threatName": f"evil{i}.exe", "classification": "Trojan", "confidenceLevel": confidence,
                                          "mitigationStatus": status, "analystVerdict": verdict, "createdAt": when.isoformat().replace("+00:00", "Z"),
                                          "sha1": "a" * 40, "filePath": "C:\\Users\\bob\\evil.exe"},
            "agentRealtimeInfo": {"agentComputerName": "WS-BOB", "agentId": "123"},
            "agentDetectionInfo": {"agentIpV4": "172.16.30.77,10.0.0.1"},
            "indicators": [{"tactics": [{"name": "Execution", "techniques": [{"name": "T1059", "link": "x"}]}]}]}


def test_sentinelone_normalisation():
    from cybersentinel.connectors import sentinelone as s1
    now = datetime.now(UTC)
    r = s1.normalise(_threat(1, now))
    assert r["level"] == 12 and r["severity"] == "critical" and r["agent_name"] == "WS-BOB" and r["agent_ip"] == "172.16.30.77"
    assert r["mitre_ids"] == ["T1059"] and r["mitre_tactics"] == ["Execution"] and r["external_id"] == "t1"
    assert s1.normalise(_threat(2, now, status="mitigated"))["level"] == 10
    assert s1.normalise(_threat(3, now, confidence="suspicious"))["level"] == 10
    low = s1.normalise(_threat(5, now, confidence="suspicious", status="mitigated"))
    assert low["level"] == 8 and low["severity"] == "high"          # every SentinelOne threat is high at least
    assert s1.normalise(_threat(4, now, verdict="false_positive")) is None


def test_sentinelone_poll_and_egress(client, login_as, db, monkeypatch):
    from cybersentinel.connectors import sentinelone as s1
    from cybersentinel.models import EgressHost
    login_as(["platform_admin"])
    url = "/api/v1/integrations/sentinelone/settings"
    assert client.put(url, headers=H, json={"values": {"console_url": "https://evil.example.com"}}).status_code == 400
    r = client.put(url, headers=H, json={"values": {"console_url": "https://usea1-acme.sentinelone.net/login"}})
    assert r.status_code == 200 and r.json()["egress"] == [{"host": "usea1-acme.sentinelone.net", "status": "approved"}]
    e = db.get(EgressHost, "usea1-acme.sentinelone.net")
    e.status = "pending"                          # as when a client's own staff asked: it waits for the provider
    db.commit()
    assert not s1.ready(db)
    ok, msg, _ = s1.connection_test(db)
    assert not ok and "approval" in msg
    e.status = "approved"
    db.commit()
    from cybersentinel import integrations as ig
    assert ig.approved_hosts(db, "sentinelone") == ["usea1-acme.sentinelone.net"]
    assert "usea1-acme.sentinelone.net" not in ig.approved_hosts(db)      # not on the intel worker's list
    r = db.get(Integration, "sentinelone")
    r.secret_fields = ["api_token"]
    db.commit()
    assert s1.ready(db)

    import json as _json
    now = datetime.now(UTC)
    calls = []

    def fake_http(method, u, headers=None, body=None, max_bytes=0):
        assert method == "GET" and u.startswith("https://usea1-acme.sentinelone.net/web/api/v2.1/")
        calls.append((u, headers))
        if "/cloud-detection/alerts" in u:
            star = {"alertInfo": {"alertId": "9", "createdAt": (now - timedelta(minutes=3)).isoformat(), "incidentStatus": "UNRESOLVED"},
                    "ruleInfo": {"name": "Suspicious PowerShell", "severity": "High"}, "agentRealtimeInfo": {"name": "WS-BOB", "id": "a1"}}
            return 200, _json.dumps({"data": [star], "pagination": {"nextCursor": None, "totalItems": 1}}).encode()
        if "/threats" in u:
            page = [_threat(1, now - timedelta(minutes=5)), _threat(2, now - timedelta(minutes=4), verdict="false_positive")]
            return 200, _json.dumps({"data": page, "pagination": {"nextCursor": None, "totalItems": 2}}).encode()
        return 200, _json.dumps({"data": [{"id": "a1", "computerName": "WS-BOB", "isActive": True, "osName": "Windows 11",
                                           "agentVersion": "24.1", "lastIpToMgmt": "172.16.30.77", "siteName": "HQ"}],
                                 "pagination": {"nextCursor": None, "totalItems": 1}}).encode()
    monkeypatch.setattr(s1, "http", fake_http)
    d = s1.poll(db, {"api_token": "tok"})
    assert d["new_alerts"] == 2 and d["star_read"] == 1 and d["agents"] == 1 and d["console"] == "https://usea1-acme.sentinelone.net"
    assert d["reported"]["threats_30d"] == 2 and d["reported"]["star_30d"] == 1 and d["backfilled"]
    from cybersentinel.models import Alert
    star = db.query(Alert).filter(Alert.external_id == "star-9").one()
    assert star.level == 10 and "Suspicious PowerShell" in star.rule_description and star.agent_name == "WS-BOB"
    assert all(h["Authorization"] == "ApiToken tok" for _, h in calls)
    assert "createdAt__gt=" in calls[0][0] and "sortOrder=asc" in calls[0][0]
    from cybersentinel.models import Endpoint
    assert db.get(Endpoint, ("sentinelone", "a1")).status == "active"



def test_fortigate_log_paths_and_missing_types(db, monkeypatch):
    _setup(db, "fortigate", "172.16.30.1:8443")
    now = datetime.now(UTC)
    ips = [{"eventtime": _ns(now), "attack": "X", "attackid": 1, "severity": "high", "action": "detected", "srcip": "203.0.113.1"}]

    def route(path):
        p = path.split("?")[0]
        if p == "/api/v2/log/memory/ips":                       # FortiOS 7.4: security logs at /log/<source>/<type>
            return 200, {"results": ips}
        if p.startswith("/api/v2/log/memory/event/"):
            return 200, {"results": []}
        return 404, {}                                          # virus, webfilter, anomaly not kept in memory here
    dev = FakeDevice({"/api/v2/monitor/system/status": lambda p: (200, {"version": "v7.4.14", "results": {"hostname": "ATH-FW-01"}}),
                      "/api/v2/log/": route})
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: dev)
    r = db.get(Integration, "fortigate")
    r.settings = {**r.settings, "log_source": "memory"}
    db.commit()
    d = fortigate.poll(db, {"api_token": "t"})
    assert d["new_alerts"] == 1 and d["paths"]["utm/ips"] == "ips"
    assert sorted(d["unavailable"]) == ["anomaly", "virus", "webfilter"]
    db.add(ConnectorStatus(name="fortigate", detail=d, last_success=now))
    db.commit()
    dev.calls.clear()
    fortigate.poll(db, {"api_token": "t"})
    assert not any("/utm/ips" in p for p, _ in dev.calls)      # the path that worked is remembered
    monkeypatch.setattr(lan, "precheck", lambda db, name, creds: (True, "", {}, [("172.16.30.1", 8443)]))
    monkeypatch.setattr("cybersentinel.vault.read_kv", lambda path: {"api_token": "t"})
    ok, msg, _ = fortigate.connection_test(db)
    assert ok and "ips 1" in msg and "skipped): anomaly, virus, webfilter" in msg


def test_fortigate_snapshot_and_admin_events(db, client, login_as, monkeypatch):
    _setup(db, "fortigate", "172.16.30.1:8443")
    now = datetime.now(UTC)
    system = [{"eventtime": _ns(now), "logid": "a1", "logdesc": "Admin login successful", "user": "admin", "srcip": "172.16.30.5", "ui": "https(172.16.30.5)"},
              {"eventtime": _ns(now), "logid": "a2", "logdesc": "Admin login successful", "user": "admin", "srcip": "45.9.20.9", "ui": "https"},
              {"eventtime": _ns(now), "logid": "a3", "logdesc": "Object attribute configured", "user": "admin", "srcip": "172.16.30.5",
               "cfgpath": "firewall.policy", "cfgobj": "12", "cfgattr": "action[accept->deny]", "ui": "GUI"}]
    deny = [{"action": "deny", "srcip": "185.220.101.3", "srccountry": "Germany", "dstip": "172.16.101.2", "dstport": 443, "service": "HTTPS", "policyid": 0},
            {"action": "deny", "srcip": "185.220.101.3", "srccountry": "Germany", "dstip": "172.16.101.2", "dstport": 22, "service": "SSH", "policyid": 0}]

    def logs(path):
        if "/traffic/forward" in path:
            assert "action%3D%3Ddeny" in path
            return 200, {"results": deny}
        if "/event/system" in path:
            return 200, {"results": system, "completed": 100}
        return 200, {"results": [], "completed": 100}
    dev = FakeDevice({
        "/api/v2/monitor/system/status": lambda p: (200, {"version": "v7.4.14", "results": {"hostname": "ATH-FW-01"}}),
        "/api/v2/monitor/system/resource/usage": lambda p: (200, {"results": {"cpu": [{"current": 7}], "mem": [{"current": 41}], "session": [{"current": 1532}]}}),
        "/api/v2/monitor/vpn/ssl": lambda p: (200, {"results": [{"user_name": "j.doe", "remote_host": "94.200.1.1", "subsessions": [{"aip": "10.212.133.5"}], "duration": 600}]}),
        "/api/v2/monitor/vpn/ipsec": lambda p: (200, {"results": [{"name": "to-DR", "rgwy": "94.200.2.2", "proxyid": [{"status": "up"}, {"status": "down"}], "incoming_bytes": 2048}]}),
        "/api/v2/monitor/firewall/policy": lambda p: (200, {"results": [{"policyid": 3, "bytes": 5000, "hit_count": 9, "active_sessions": 2}]}),
        "/api/v2/cmdb/firewall/policy": lambda p: (403, {}),
        "/api/v2/log/disk/": logs})
    monkeypatch.setattr(lan, "client", lambda ip, port, creds, timeout=30: dev)
    d = fortigate.poll(db, {"api_token": "t"})
    s = d["snapshot"]
    assert s["health"]["cpu"] == 7 and s["ha"] is None and s["ssl_vpn"][0]["tunnel_ip"] == "10.212.133.5"
    assert s["ipsec"][0]["up"] == 1 and s["policies"][0] == {"id": 3, "name": None, "action": None, "bytes": 5000, "hits": 9, "sessions": 2, "last_used": None}
    assert s["denied"]["sources"] == [{"value": "185.220.101.3", "count": 2}] and s["denied"]["sessions"] == 2
    lv = {a.raw["logid"]: (a.rule_id, a.level) for a in db.query(Alert).all()}
    assert lv == {"a1": ("fgt-admin-login-ok", 3), "a2": ("fgt-admin-login-ok", 10), "a3": ("fgt-config-change", 5)}
    db.add(ConnectorStatus(name="fortigate", last_success=now, detail=d))
    db.commit()
    login_as(["soc_analyst"])
    r = client.get("/api/v1/network/summary").json()
    assert r["devices"][0]["snapshot"]["health"]["memory"] == 41
    assert {a["rule_id"] for a in r["admin"]} == {"fgt-admin-login-ok", "fgt-config-change"}


def test_a_busy_slice_is_stored_in_more_than_one_statement(db):
    """6,000 alerts in one read: as one INSERT that is more values than PostgreSQL takes, and the connector stopped."""
    now = datetime.now(UTC)
    docs = [{"_id": f"busy{i}", "@timestamp": (now - timedelta(seconds=i % 600)).isoformat(), "event_type": "alert",
             "src_ip": "172.16.9.95", "dest_ip": "198.51.100.4", "app_proto": "smb",
             "alert": {"signature": "ET SCAN Many", "signature_id": 2025707, "severity": 2, "category": "Scan"}}
            for i in range(6000)]
    rows = [clear_ndr.normalise(d) for d in docs]
    assert len(rows) * len(rows[0]) > 65535                 # the case that failed
    assert lan.store_alerts(db, rows) == 6000
    db.commit()
    assert lan.store_alerts(db, rows[:700]) == 0 and lan.store_alerts(db, []) == 0
    assert db.query(Alert).filter(Alert.source == "clear_ndr").count() == 6000


def test_summary_dashboard_ndr_panel(client, login_as, db):
    now = datetime.now(UTC)
    docs = [{"_id": f"n{i}", "@timestamp": (now - timedelta(minutes=i)).isoformat(), "event_type": "alert",
             "src_ip": "172.16.9.95" if i % 2 else "203.0.113.7", "dest_ip": "198.51.100.4", "app_proto": "smb",
             "alert": {"signature": "ET INFO SMB2 NT Create AndX Request For a .bat File" if i % 2 else "ET DNS Query for .to TLD",
                       "signature_id": 2025707 + i % 2, "severity": 2, "category": "Potentially Bad Traffic"}}
            for i in range(6)]
    lan.store_alerts(db, [clear_ndr.normalise(d) for d in docs])
    db.add(ConnectorStatus(name="clear_ndr", last_success=now, detail={"day_total": 10000, "severity_copied": 2,
                                                                         "catching_up": True, "cursor": 1}))
    db.commit()
    login_as(["soc_analyst"])
    r = client.get("/api/v1/network/summary").json()
    n = r["ndr"]
    assert n["categories"] == [{"value": "Potentially Bad Traffic", "count": 6}]
    assert n["protocols"][0] == {"value": "smb", "count": 6} and n["destinations"][0]["value"] == "198.51.100.4"
    assert [h["ip"] for h in n["hosts"]] == ["172.16.9.95"] and n["hosts"][0]["count"] == 3     # internal hosts only
    assert n["coverage"]["day_total"] == 10000 and n["coverage"]["catching_up"]
    assert sum(p["value"] for p in r["trend"]["clear_ndr"]["points"]) == 6 and len(r["trend"]["clear_ndr"]["points"]) == 24
    assert set(r["kpis"]) >= {"vpn_failed", "web_blocked", "ips", "bad_sources"}
    assert len(client.get("/api/v1/network/summary?hours=168").json()["trend"]["fortigate"]["points"]) == 28


def test_ndr_findings_grouped_per_host(db, monkeypatch):
    from cybersentinel import ndr_findings
    from cybersentinel.routers.alerts import _findings
    monkeypatch.setattr(ndr_findings, "dns_servers", lambda db: {"172.16.30.20"})
    now = datetime.now(UTC)

    def doc(i, src, dst, sig, proto="dns"):
        return {"_id": f"f{i}", "@timestamp": (now - timedelta(minutes=i)).isoformat(), "event_type": "alert",
                "src_ip": src, "dest_ip": dst, "app_proto": proto, "alert": {"signature": sig, "signature_id": 1000 + i,
                                                                             "severity": 2}}
    docs = [doc(1, "172.16.111.224", "172.16.30.20", "ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net"),
            doc(2, "172.16.111.224", "172.16.30.20", "ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net"),
            doc(3, "172.16.30.20", "8.8.8.8", "ET INFO DNS Query for TOR Hidden Domain .onion Accessible Via TOR"),
            doc(4, "172.16.11.153", "172.16.9.60", "ET INFO SMB2 NT Create AndX Request For an Executable File", "smb"),
            doc(5, "172.16.9.39", "172.16.30.20", "ET INFO SMB2 NT Create AndX Request For a .bat File", "smb"),
            doc(6, "172.16.11.7", "8.8.8.8", "ET INFO OpenAI API Domain in DNS Lookup (api .openai .com)"),
            doc(7, "203.0.113.9", "172.16.30.20", "ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net"),
            doc(8, "172.16.11.7", "8.8.8.8", "ET POLICY something unrelated")]
    lan.store_alerts(db, [clear_ndr.normalise(d) for d in docs])
    db.commit()
    f = {(x["code"], x["subject"]): x for x in ndr_findings.findings(db)}
    assert set(f) == {("NET-12", "172.16.111.224"), ("NET-11", "172.16.30.20"), ("NET-13", "172.16.11.153"),
                      ("NET-15", "172.16.11.7")}                    # .bat only to the DC = logon script; public src skipped
    assert f[("NET-12", "172.16.111.224")]["severity"] == "medium" and "2 alert(s)" in f[("NET-12", "172.16.111.224")]["title"]
    assert f[("NET-11", "172.16.30.20")]["severity"] == "medium" and "DNS server" in f[("NET-11", "172.16.30.20")]["title"]
    assert f[("NET-13", "172.16.11.153")]["severity"] == "medium" and "172.16.9.60" in f[("NET-13", "172.16.11.153")]["title"]
    assert f[("NET-15", "172.16.11.7")]["severity"] == "low"
    assert {x["code"] for x in _findings(db)} >= {"NET-11", "NET-12", "NET-13", "NET-15"}
    assert ndr_findings.kind_of("ET INFO External IP Lookup Domain in DNS Lookup (ipinfo .io)") == "NET-14"
    assert ndr_findings.kind_of("ET DNS Query for .to TLD") == "NET-16"
