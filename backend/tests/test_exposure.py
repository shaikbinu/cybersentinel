# ruff: noqa: E501
"""Dark web and exposure monitoring: own accounts in public breach data (XposedOrNot free, HIBP paid)."""

import json
from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import exposure, providers
from cybersentinel.models import ConnectorStatus, EgressHost, ExposedAccount, M365SigninSeen
from cybersentinel.routers import integrations as router

H = {"X-CS-Request": "1"}
NOW = datetime(2026, 12, 6, 8, 0, tzinfo=UTC)

LEAK = {"ExposedBreaches": {"breaches_details": [
    {"breach": "ExampleLeak", "xposed_date": "2021", "xposed_data": "Email addresses;Passwords", "password_risk": "plaintext"},
    {"breach": "OldForum", "xposed_date": "2014", "xposed_data": "Email addresses;Usernames", "password_risk": ""}]}}
CLEAN = {"ExposedBreaches": None, "BreachesSummary": {"site": ""}}


@pytest.fixture
def kv(monkeypatch):
    store: dict = {}

    def write(path, values, merge=True):
        store.setdefault(path, {}).update(values)
        return sorted(store[path])
    monkeypatch.setattr(router, "write_kv", write)
    return store


def _seen(db, *accounts):
    for a in accounts:
        db.add(M365SigninSeen(account=a, ip="2.50.5.121", first_seen=NOW, last_seen=NOW))
    db.commit()


def test_parsers_keep_own_domain_only():
    b = exposure.parse_xon_analytics(LEAK)
    assert [x["name"] for x in b] == ["ExampleLeak", "OldForum"] and exposure.severity(b) == "high"
    assert exposure.parse_xon_analytics(CLEAN) == []
    assert exposure.severity([{"name": "x", "date": "", "data": "Passwords", "password_risk": "hardtocrack"}]) == "medium"
    assert exposure.severity([{"name": "x", "date": "", "data": "Email addresses", "password_risk": ""}]) == "low"
    dom = {"metrics": {"Breaches_Details": [{"breach": "A", "email": "a@corp.example", "domain": "corp.example"},
                                            {"breach": "A", "email": "x@other.example", "domain": "other.example"}],
                       "Detailed_Breach_Info": {"A": {"breached_date": "2020-01-02T00:00:00", "xposed_data": "Passwords", "password_risk": "easytocrack"}}}}
    got = exposure.parse_xon_domain(dom, ["corp.example"])
    assert list(got) == ["a@corp.example"] and got["a@corp.example"][0]["date"] == "2020-01-02"
    hibp = exposure.parse_hibp_domain({"bob": ["Adobe"]}, "corp.example", {"Adobe": {"Title": "Adobe", "BreachDate": "2013-10-04", "DataClasses": ["Email addresses", "Passwords"]}})
    assert hibp["bob@corp.example"][0]["name"] == "Adobe" and exposure.severity(hibp["bob@corp.example"]) == "medium"


def test_free_mode_sends_only_own_addresses_within_the_limit(db, monkeypatch):
    db.add(ConnectorStatus(name="m365", detail={"posture": {"roles": {"global_admin_upns": ["admin@corp.example"]}}}))
    _seen(db, "carol@corp.example", "dave@corp.example", "guest@partner.example")
    calls = []

    def http(method, url, headers=None, body=None, max_bytes=0):
        calls.append(url)
        return 200, json.dumps(LEAK if "carol" in url else CLEAN).encode()
    monkeypatch.setattr(providers, "http", http)
    from cybersentinel.models import Integration
    db.add(Integration(name="xposedornot", template="xposedornot", enabled=True, settings={"domains": "corp.example", "per_day": 2},
                       secret_fields=[], updated_at=NOW, updated_by="t"))
    db.commit()
    msg = exposure.run(db, "xposedornot", "xposedornot", {}, {"domains": "corp.example", "per_day": 2}, now=NOW, sleep=lambda s: None)
    cov = exposure.coverage(db, now=NOW)[0]
    assert cov["known_accounts"] == 3 and cov["checked"] == 2 and cov["waiting"] == 1 and cov["days_to_finish"] == 1 and cov["mode"] == "per account"
    assert msg.startswith("2 accounts checked") and "1 waiting" in msg
    assert "admin%40corp.example" in calls[0]                     # administrators first
    assert not any("partner.example" in c for c in calls)       # never another domain
    assert all(c.startswith("https://api.xposedornot.com/v1/breach-analytics?email=") for c in calls)
    # the daily limit is used up: nothing more today; tomorrow the remaining account
    assert exposure.run(db, "xposedornot", "xposedornot", {}, {"domains": "corp.example", "per_day": 2}, now=NOW, sleep=lambda s: None).startswith("0 accounts")
    exposure.run(db, "xposedornot", "xposedornot", {}, {"domains": "corp.example", "per_day": 2}, now=NOW + timedelta(days=1, minutes=1), sleep=lambda s: None)
    rows = {r.account: r for r in db.query(ExposedAccount)}
    assert set(rows) == {"admin@corp.example", "carol@corp.example", "dave@corp.example"}
    assert rows["carol@corp.example"].exposed and rows["carol@corp.example"].first_seen is not None
    assert not rows["dave@corp.example"].exposed


def test_domain_key_mode_once_a_day(db, monkeypatch):
    calls = []

    def http(method, url, headers=None, body=None, max_bytes=0):
        calls.append((method, url, headers))
        return 200, json.dumps({"status": "success", "metrics": {"Breaches_Details": [{"breach": "A", "email": "a@corp.example"}],
                                                                  "Detailed_Breach_Info": {"A": {"xposed_data": "Passwords", "password_risk": "plaintext"}}}}).encode()
    monkeypatch.setattr(providers, "http", http)
    st = {"domains": "corp.example"}
    assert exposure.run(db, "xposedornot", "xposedornot", {"api_key": "k"}, st, now=NOW) == "1 exposed addresses of the domain"
    assert calls[0][0] == "POST" and calls[0][2]["x-api-key"] == "k"
    assert exposure.run(db, "xposedornot", "xposedornot", {"api_key": "k"}, st, now=NOW + timedelta(hours=2)) == "checked in the last 24 hours"
    assert len(calls) == 1


def test_findings_and_identity_page(db, client, login_as):
    db.add(ExposedAccount(source="xposedornot", account="carol@corp.example", exposed=True, first_seen=NOW, checked_at=NOW,
                          breaches=exposure.parse_xon_analytics(LEAK)))
    db.add(ExposedAccount(source="xposedornot", account="erin@corp.example", exposed=True, first_seen=NOW, checked_at=NOW,
                          breaches=[{"name": "Spam", "date": "2019", "data": "Email addresses", "password_risk": ""}]))
    db.add(ExposedAccount(source="xposedornot", account="dave@corp.example", exposed=False, checked_at=NOW, breaches=[]))
    db.commit()
    login_as(["soc_analyst", "platform_admin"])
    f = [x for x in client.get("/api/v1/alerts/queue").json()["findings"] if x["source"] == "Dark web monitoring"]
    assert len(f) == 1 and f[0]["code"] == "DW-01" and f[0]["subject"] == "carol@corp.example" and "ExampleLeak" in f[0]["title"]
    e = client.get("/api/v1/identity/exposure").json()
    assert len(e["checked_accounts"]) == 3 and e["checked_accounts"][-1]["exposed"] is False and e["checked_accounts"][0]["next_check"]
    assert e["checked"] == 3 and e["exposed"] == 2 and [a["account"] for a in e["accounts"]] == ["carol@corp.example", "erin@corp.example"]


def test_added_from_the_integrations_page(db, client, login_as, kv):
    login_as(["platform_admin"])
    bad = client.post("/api/v1/integrations", headers=H, json={"template": "xposedornot", "values": {"domains": "10.0.0.1"}})
    assert bad.status_code == 400
    r = client.post("/api/v1/integrations", headers=H, json={"template": "xposedornot", "values": {"domains": "Corp.Example, sub.corp.example"}})
    assert r.status_code == 201, r.text
    card = r.json()
    assert card["settings"]["domains"] == "corp.example, sub.corp.example" and card["egress"] == [{"host": "api.xposedornot.com", "status": "approved"}]
    assert db.get(EgressHost, "api.xposedornot.com").status == "approved"
    r = client.post("/api/v1/integrations", headers=H, json={"template": "hibp", "values": {"domains": "corp.example"}})
    assert r.status_code == 400   # the paid service needs its key
