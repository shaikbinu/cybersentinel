# ruff: noqa: E501  (test data)
"""Palo Alto connector: read-only XML API (log queries and show commands only), classification, polling and the page."""

import urllib.parse
from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import egress
from cybersentinel.connectors import lan, paloalto
from cybersentinel.models import Alert, Integration

OFFSET = 240   # the firewall's clock runs in UTC+4


def _local(dt: datetime) -> str:
    return (dt.replace(tzinfo=None) + timedelta(minutes=OFFSET)).strftime("%Y/%m/%d %H:%M:%S")


def test_clock_offset_and_time():
    now = datetime(2026, 12, 17, 10, 5, 0, tzinfo=UTC)
    assert paloalto.clock_offset("Thu Dec 17 14:05:12 +04 2026\n", now) == 240
    assert paloalto.clock_offset("Thu Dec 17 05:35:01 EST 2026", now) == -270
    assert paloalto.clock_offset("garbage") == 0
    assert paloalto._ts({"time_generated": "2026/12/17 14:00:00"}, 240) == datetime(2026, 12, 17, 10, 0, tzinfo=UTC)
    assert paloalto._ts({"high_res_timestamp": "2026-12-17T14:00:00.250+04:00"}, 0) == datetime(2026, 12, 17, 10, 0, 0, 250000, tzinfo=UTC)
    assert paloalto.local_text(now, 240) == "2026/12/17 14:05:00"


def test_xml_safety():
    with pytest.raises(ValueError):
        paloalto._parse(b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "x">]><r>&a;</r>')
    with pytest.raises(RuntimeError, match="web page"):
        paloalto._parse(b"<html><body>Login</body>")


def test_classification():
    now = datetime.now(UTC)
    base = {"time_generated": _local(now), "receive_time": _local(now), "serial": "0123", "seqno": "1", "device_name": "PA-HQ"}
    ips = {**base, "subtype": "vulnerability", "severity": "critical", "action": "reset-both", "threatid": "Apache Log4j Remote Code Execution Vulnerability(91991)",
           "tid": "91991", "src": "203.0.113.9", "dst": "172.16.30.10", "dport": "443", "app": "web-browsing"}
    r = paloalto.normalise("threat", ips, "x", OFFSET)
    assert r["rule_id"] == "pan-ips-91991" and r["level"] == 10 and "blocked" in r["rule_groups"]      # stopped: high
    assert r["rule_description"].startswith("IPS: Apache Log4j") and r["location"] == "203.0.113.9 -> 172.16.30.10:443"
    assert abs((r["ts"] - now).total_seconds()) < 2 and r["agent_name"] == "PA-HQ"
    assert paloalto.normalise("threat", {**ips, "action": "alert"}, "x", OFFSET)["level"] == 12           # let through
    assert paloalto.normalise("threat", {**ips, "severity": "medium"}, "x", OFFSET) is None               # below the chosen severity
    assert paloalto.normalise("threat", {**ips, "severity": "medium", "action": "alert"}, "x", OFFSET, "medium")["level"] == 7
    assert paloalto.normalise("threat", {**ips, "subtype": "spyware"}, "x", OFFSET)["rule_id"] == "pan-spy-91991"
    assert paloalto.normalise("threat", {**ips, "subtype": "virus", "severity": "low"}, "x", OFFSET)["rule_id"] == "pan-av-91991"
    assert paloalto.normalise("threat", {**ips, "subtype": "file"}, "x", OFFSET) is None
    url = {**base, "category": "phishing", "action": "block-url", "misc": "login-micros0ft.example/", "src": "172.16.30.50"}
    assert paloalto.normalise("url", url, "x", OFFSET)["rule_id"] == "pan-url-phishing"
    ok = paloalto.normalise("url", {**url, "action": "alert"}, "x", OFFSET)
    assert ok["rule_id"] == "pan-urlok-phishing" and ok["level"] == 10 and "allowed" in ok["rule_groups"]
    assert paloalto.normalise("url", {**url, "category": "news"}, "x", OFFSET) is None
    assert paloalto.normalise("url", {**url, "category": "news", "url_category_list": "news,malware"}, "x", OFFSET)["rule_id"] == "pan-url-malware"
    wf = {**base, "category": "malicious", "action": "allow", "misc": "invoice.exe", "filetype": "pe"}
    assert paloalto.normalise("wildfire", wf, "x", OFFSET)["level"] == 12
    assert paloalto.normalise("wildfire", {**wf, "category": "benign"}, "x", OFFSET) is None
    gp = {**base, "eventid": "gateway-auth", "status": "failure", "srcuser": "alice", "public_ip": "198.51.100.7"}
    g = paloalto.normalise("globalprotect", gp, "x", OFFSET)
    assert g["rule_id"] == "pan-gp-login-fail" and g["src_ip"] == "198.51.100.7" and "alice" not in g["rule_description"]
    assert paloalto.normalise("globalprotect", {**gp, "status": "success"}, "x", OFFSET)["rule_id"] == paloalto.GP_OK
    assert paloalto.normalise("globalprotect", {**gp, "status": "success", "eventid": "portal-auth"}, "x", OFFSET) is None
    sysf = {**base, "subtype": "auth", "eventid": "auth-fail", "opaque": "failed authentication for user 'admin'. Reason: Invalid username/password. From: 198.51.100.20."}
    s = paloalto.normalise("system", sysf, "x", OFFSET)
    assert s["rule_id"] == "pan-auth-fail" and s["src_ip"] == "198.51.100.20" and "internet" in s["rule_description"]
    adm = {**base, "subtype": "general", "eventid": "auth-success", "opaque": "User admin logged in via Web from 172.16.30.99 using https"}
    assert paloalto.normalise("system", adm, "x", OFFSET)["level"] == 3
    cfg = {**base, "cmd": "set", "path": "vsys  vsys1 rulebase security rules Allow-Any", "admin": "admin", "client": "Web", "host": "172.16.30.99", "result": "Succeeded"}
    c = paloalto.normalise("config", cfg, "x", OFFSET)
    assert c["rule_id"] == "pan-config-change" and c["level"] == 5 and "rulebase security rules Allow-Any" in c["rule_description"]
    assert paloalto.normalise("config", {**cfg, "cmd": "commit"}, "x", OFFSET) is None


class FakePan:
    """A firewall answering the XML API (and recording what was asked)."""

    def __init__(self, logs, now):
        self.logs, self.now, self.calls, self.jobs = logs, now, [], {}

    def get(self, path, headers):
        assert path.startswith("/api/?")
        q = dict(urllib.parse.parse_qsl(path.split("?", 1)[1]))
        self.calls.append((q, headers))
        if q["type"] == "op":
            assert q["cmd"].startswith("<show>")                     # read-only: show commands only
            if "<system><info>" in q["cmd"]:
                return 200, b'<response status="success"><result><system><hostname>PA-HQ</hostname><model>PA-3220</model><serial>0123</serial><sw-version>11.1.4</sw-version></system></result></response>'
            if "<clock>" in q["cmd"]:
                clock = (self.now.replace(tzinfo=None) + timedelta(minutes=OFFSET)).strftime("%a %b %d %H:%M:%S +04 %Y")
                return 200, f'<response status="success"><result>{clock}\n</result></response>'.encode()
            if "<session><info>" in q["cmd"]:
                return 200, b'<response status="success"><result><num-active>1200</num-active><num-max>2000000</num-max><cps>40</cps></result></response>'
            return 200, b'<response status="error"><msg><line>not offered</line></msg></response>'
        assert q["type"] == "log" and q.get("action") in (None, "get", "finish")
        if q.get("action") == "get":
            kind = self.jobs[q["job-id"]]
            entries = "".join("<entry>" + "".join(f"<{k}>{v}</{k}>" for k, v in e.items()) + "</entry>" for e in self.logs.get(kind, []))
            return 200, f'<response status="success"><result><job><status>FIN</status></job><log><logs progress="100">{entries}</logs></log></result></response>'.encode()
        if q["log-type"] == "globalprotect":                         # an older PAN-OS: GlobalProtect is in the system log
            return 200, b'<response status="error" code="17"><msg><line>Invalid log type</line></msg></response>'
        jid = str(len(self.jobs) + 1)
        self.jobs[jid] = q["log-type"]
        return 200, f'<response status="success"><result><msg><line>query job enqueued with jobid {jid}</line></msg><job>{jid}</job></result></response>'.encode()


def _setup(db, address="172.16.30.2"):
    db.add(Integration(name="paloalto", enabled=True, secret_fields=["api_key"],
                       settings={"address": address, "firewall_targets": [list(x) for x in lan.parse_targets(address, 443)]}))
    db.commit()


def _logs(now):
    t = lambda m: {"time_generated": _local(now - timedelta(minutes=m)), "receive_time": _local(now - timedelta(minutes=m)), "serial": "0123"}  # noqa: E731
    return {
        "threat": [{**t(5), "seqno": "11", "subtype": "vulnerability", "severity": "critical", "action": "alert", "threatid": "Exploit(30001)", "tid": "30001",
                    "src": "203.0.113.9", "dst": "172.16.30.10", "dport": "443"}],
        "url": [{**t(4), "seqno": "21", "category": "phishing", "action": "block-url", "misc": "bad.example/", "src": "172.16.30.50", "dst": "203.0.113.80", "dport": "443"}],
        "system": [{**t(3), "seqno": "31", "subtype": "globalprotect", "eventid": "globalprotectgateway-auth-fail", "opaque": "GlobalProtect gateway user authentication failed. Login from: 198.51.100.7."},
                   {**t(2), "seqno": "32", "subtype": "globalprotect", "eventid": "globalprotectgateway-auth-succ", "opaque": "GlobalProtect gateway user authentication succeeded. Login from: 198.51.100.7."}],
        "config": [{**t(1), "seqno": "41", "cmd": "edit", "path": "rulebase security rules Allow-RDP", "admin": "netadmin", "client": "Web", "host": "172.16.30.99", "result": "Succeeded"}],
    }


def test_poll_stores_alerts_read_only(db, monkeypatch):
    _setup(db)
    now = datetime.now(UTC)
    dev = FakePan(_logs(now), now)
    monkeypatch.setattr(paloalto, "client", lambda ip, port, creds, timeout=30: dev)
    d = paloalto.poll(db, {"api_key": "k"})
    assert d["clock_offset"] == OFFSET and d["device"]["hostname"] == "PA-HQ" and d["address"] == "172.16.30.2:443"
    assert d["unavailable"] == ["globalprotect"] and d["snapshot"]["sessions"]["active"] == 1200
    assert d["new_alerts"] == 5
    rows = {a.rule_id: a for a in db.query(Alert).filter(Alert.source == "paloalto").all()}
    assert set(rows) == {"pan-ips-30001", "pan-url-phishing", "pan-gp-login-fail", paloalto.GP_OK, "pan-config-change"}
    assert "after 1 failed login" in rows[paloalto.GP_OK].rule_description
    assert abs((rows["pan-ips-30001"].ts - (now - timedelta(minutes=5))).total_seconds()) < 2
    assert all(h == {"X-PAN-KEY": "k"} for _, h in dev.calls)
    assert {q["type"] for q, _ in dev.calls} == {"op", "log"}
    assert paloalto.poll(db, {"api_key": "k"})["new_alerts"] == 0               # the same logs again: nothing new


def test_refused_key(db, monkeypatch):
    _setup(db)

    class Refuse:
        def get(self, path, headers):
            return 403, b'<response status="error" code="403"><result><msg>Invalid Credential</msg></result></response>'
    monkeypatch.setattr(paloalto, "client", lambda ip, port, creds, timeout=30: Refuse())
    with pytest.raises(PermissionError):
        paloalto.poll(db, {"api_key": "wrong"})


def test_card_firewall_and_page(client, login_as, db, monkeypatch):
    _setup(db, "172.16.30.2, 172.16.30.3:8443")
    login_as(["platform_admin"])
    cards = {c["name"]: c for c in client.get("/api/v1/integrations").json()["integrations"]}
    assert cards["paloalto"]["available"] and any(f["key"] == "api_key" and f["secret"] for f in cards["paloalto"]["fields"])
    assert lan.TARGETS["paloalto"].set_name == "pan_targets"
    import io
    import sys
    out = io.StringIO()
    monkeypatch.setattr(sys, "stdout", out)
    assert egress.main(["lan-targets", "paloalto"]) == 0
    monkeypatch.undo()
    assert out.getvalue().split("\n")[:2] == ["172.16.30.2 443", "172.16.30.3 8443"]
    now = datetime.now(UTC)
    monkeypatch.setattr(paloalto, "client", lambda ip, port, creds, timeout=30: FakePan(_logs(now), now))
    paloalto.poll(db, {"api_key": "k"})
    login_as(["soc_analyst"])
    r = client.get("/api/v1/paloalto/summary")
    assert r.status_code == 200
    body = r.json()
    assert body["kpis"]["alerts"] == 5 and body["kpis"]["gp_failed"] == 1 and body["kpis"]["config_changes"] == 1
    assert body["admin"][0]["admin"] == "netadmin" and body["globalprotect"]["sources"][0]["value"] == "198.51.100.7"
    assert {c["key"]: c["count"] for c in body["categories"]}["ips"] == 1
    login_as(["ai_admin"])
    assert client.get("/api/v1/paloalto/summary").status_code == 403
