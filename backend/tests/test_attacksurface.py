# ruff: noqa: E501
"""Attack Surface: names from certificate-transparency logs, resolved through DNS over HTTPS; passive only."""

import json
import urllib.parse
from datetime import UTC, datetime, timedelta

from cybersentinel import attacksurface, emailsec
from cybersentinel.models import ConnectorStatus, Integration

NOW = datetime(2026, 12, 15, 8, 0, tzinfo=UTC)


def _cert(names: str, days: int, issuer="C=US, O=Let's Encrypt, CN=R11"):
    return {"issuer_name": issuer, "name_value": names, "not_after": (NOW + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S")}


CT = [
    _cert("corp.example\nwww.corp.example", 60),
    _cert("www.corp.example", 80),                      # a newer certificate for www: latest expiry wins
    _cert("vpn.corp.example", 5),                       # expires soon
    _cert("old-app.corp.example", 40),                  # CNAME to a deleted Azure app
    _cert("intranet.corp.example", 50),                 # private address in public DNS
    _cert("*.dev.corp.example", 70),                    # wildcard: the base name is listed
    _cert("other.example", 70),                         # another domain: ignored
    {"name_value": "gone.corp.example", "not_after": (NOW - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%S")},
]
DNS = {
    ("corp.example", "A"): ["203.0.113.10"],
    ("www.corp.example", "A"): ["203.0.113.10"],
    ("vpn.corp.example", "A"): ["203.0.113.20"],
    ("old-app.corp.example", "CNAME"): ["old-app.azurewebsites.net."],
    ("intranet.corp.example", "A"): ["10.1.2.3"],
    ("dev.corp.example", "A"): ["203.0.113.30"],
}


def fake(calls: list):
    types = emailsec.TYPES

    def http(method, url, headers=None, body=None, max_bytes=0):
        calls.append(url)
        if url.startswith(attacksurface.CRT):
            return 200, json.dumps(CT).encode()
        assert url.startswith(emailsec.DOH + "?"), url
        q = dict(urllib.parse.parse_qsl(url.split("?", 1)[1]))
        got = DNS.get((q["name"], q["type"]))
        if got is None:
            return 200, json.dumps({"Status": 3}).encode()
        return 200, json.dumps({"Status": 0, "Answer": [{"type": types[q["type"]], "data": d} for d in got]}).encode()
    return http


def test_names_from_ct_and_their_issues():
    calls: list = []
    res = attacksurface.check_domain("corp.example", fake(calls), NOW)
    hosts = {h["name"]: h for h in res["hosts"]}
    assert set(hosts) == {"corp.example", "www.corp.example", "vpn.corp.example", "old-app.corp.example",
                          "intranet.corp.example", "dev.corp.example"}
    assert hosts["www.corp.example"]["expires"].startswith((NOW + timedelta(days=80)).strftime("%Y-%m-%d"))
    assert hosts["www.corp.example"]["issuer"] == "Let's Encrypt" and hosts["www.corp.example"]["issues"] == []
    codes = {n: [i["code"] for i in h["issues"]] for n, h in hosts.items()}
    assert codes["old-app.corp.example"] == ["AS-01"]
    assert "AS-02" in codes["vpn.corp.example"] and "AS-04" in codes["vpn.corp.example"]
    assert [i["severity"] for i in hosts["vpn.corp.example"]["issues"] if i["code"] == "AS-02"] == ["high"]
    assert codes["intranet.corp.example"] == ["AS-03"]
    assert codes["dev.corp.example"] == ["AS-04"] and hosts["dev.corp.example"]["issues"][0]["severity"] == "medium"
    # passive: only crt.sh and the DNS-over-HTTPS resolver are contacted, never our hosts
    assert all(c.startswith((attacksurface.CRT, emailsec.DOH)) for c in calls)


def test_run_keeps_last_good_result_when_crtsh_is_busy(db, client, login_as):
    db.add(Integration(name="attack_surface", template="attack_surface", enabled=True, settings={"domains": "corp.example"},
                       secret_fields=[], updated_at=NOW, updated_by="t"))
    db.commit()
    msg = attacksurface.run(db, "attack_surface", {"domains": "corp.example"}, http=fake([]), now=NOW)
    assert msg.startswith("6 name(s) on 1 domain(s)")

    def busy(method, url, headers=None, body=None, max_bytes=0):
        return 503, b""
    try:
        attacksurface.run(db, "attack_surface", {"domains": "corp.example"}, http=busy, now=NOW + timedelta(days=1))
        raise AssertionError("expected an error")
    except attacksurface.providers.ServiceError as e:
        assert "crt.sh answered 503" in str(e)
    row = db.get(ConnectorStatus, "attack_surface")
    assert len(row.detail["domains"][0]["hosts"]) == 6 and "503" in row.detail["domains"][0]["stale_error"]

    codes = [f["code"] for f in attacksurface.findings(db)]
    assert codes.count("AS-01") == 1 and "AS-02" in codes and codes[-1] == "AS-04"

    login_as(["soc_analyst"])
    r = client.get("/api/v1/attack-surface/summary")
    assert r.status_code == 200, r.text
    assert r.json()["configured"] is True and r.json()["integrations"][0]["domains"][0]["domain"] == "corp.example"
    q = client.get("/api/v1/alerts/queue").json()
    assert any(f["code"] == "AS-01" for f in q["findings"])


def test_summary_before_setup(login_as, client):
    login_as(["customer_viewer"])
    r = client.get("/api/v1/attack-surface/summary")
    assert r.status_code == 200 and r.json() == {"configured": False, "integrations": []}
