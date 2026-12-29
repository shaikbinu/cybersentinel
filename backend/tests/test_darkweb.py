# ruff: noqa: E501
"""Dark web detail: infostealer report import (no passwords kept), free domain summary, findings DW-03/04/06."""

import json
from datetime import UTC, datetime, timedelta

from cybersentinel import darkweb, providers
from cybersentinel.models import AuditLog, DarkwebRecord

H = {"X-CS-Request": "1"}

NOW = datetime(2026, 12, 6, 12, tzinfo=UTC)
OWN = {"corp.example"}

CSV = """Captured Credential,URL,Password,Infected,Computer Name,Source,Status
dana@corp.example,https://portal.corp.example/login,s3cret!,"Nov 30, 2026",DESKTOP-1,,
ian@corp.example,https://login.microsoftonline.com/common/oauth2,hunter2,2026-07-13,LAPTOP-9,,
ian@corp.example,https://accounts.autodesk.com/,x,2026-11-06,LAPTOP-9,,
eve@gmail.com,https://shop.example.net/,y,2026-11-06,,,
,portal.corp.example,,2026-11-29,,Market bot,On Sale
bob@corp.example,https://auth.corp.example/user/password/reset/0b1c2d3e-aaaa-bbbb-cccc/eyJhbGciOiJIUzI1NiJ9abcdefghijklmnop,z,2026-11-01,,,
"""


def test_parse_import_keeps_no_passwords_and_rates_severity():
    rows, total, skipped = darkweb.parse_import(CSV, "report.csv", OWN, NOW)
    assert total == 6 and skipped == 1                       # gmail account on a third-party site is not ours
    by = {(r["account"], r["site_host"]): r for r in rows}
    dana = by[("dana@corp.example", "portal.corp.example")]
    assert dana["kind"] == "stealer_log" and dana["category"] == "own" and dana["severity"] == "critical" and dana["password_included"]
    assert by[("ian@corp.example", "login.microsoftonline.com")]["severity"] == "high"       # Microsoft 365, older than 30 days
    assert by[("ian@corp.example", "accounts.autodesk.com")]["severity"] == "medium"         # other website
    sale = by[("", "portal.corp.example")]
    assert sale["kind"] == "for_sale" and sale["venue"] == "Market bot"
    reset = by[("bob@corp.example", "auth.corp.example")]["site"]
    assert "eyJ" not in reset and reset.endswith("/…/…")                                    # reset tokens dropped
    assert "s3cret" not in json.dumps(rows, default=str) and "hunter2" not in json.dumps(rows, default=str)


def test_json_report_and_date_formats():
    doc = {"findings": [{"email": "A@corp.example", "url": "login.microsoftonline.com", "infection_date": "Feb 8, 2026", "type": "Stealer log"},
                        {"email": "b@corp.example", "type": "Employee credential leak", "date": "2026-10-01", "password": "p"}]}
    rows, total, _ = darkweb.parse_import(json.dumps(doc), "x.json", OWN, NOW)
    assert total == 2 and rows[0]["account"] == "a@corp.example" and rows[0]["infected_at"] == datetime(2026, 2, 8, tzinfo=UTC)
    assert rows[1]["kind"] == "breach" and rows[1]["severity"] == "medium"


def test_import_api_findings_export_and_delete(db, client, login_as):
    login_as(["soc_analyst", "platform_admin"])
    r = client.post("/api/v1/integrations", headers=H, json={"template": "hudsonrock", "values": {"domains": "corp.example"}})
    assert r.status_code == 201, r.text
    assert [e["host"] for e in r.json()["egress"]] == ["cavalier.hudsonrock.com"]
    # the API rates "recent" against today's date, so the two recent rows are dated a few days ago, not a fixed day
    recent = (datetime.now(UTC) - timedelta(days=5)).date().isoformat()
    csv = CSV.replace('"Nov 30, 2026"', recent).replace("2026-11-29", recent)
    r = client.post("/api/v1/darkweb/import", headers=H, json={"filename": "report.csv", "content": csv, "label": "Free scan"})
    assert r.status_code == 201, r.text
    assert r.json()["accepted"] == 5 and r.json()["skipped"] == 1
    d = client.get("/api/v1/darkweb/detail").json()
    assert d["tiles"]["stolen_credentials"] == 4 and d["tiles"]["for_sale"] == 1 and d["tiles"]["important"] == 3
    assert d["accounts"][0]["account"] == "dana@corp.example" and d["imports"][0]["label"] == "Free scan"
    recs = client.get("/api/v1/darkweb/records?account=ian@corp.example").json()["records"]
    assert {x["site_host"] for x in recs} == {"login.microsoftonline.com", "accounts.autodesk.com"}
    f = [x for x in client.get("/api/v1/alerts/queue").json()["findings"] if x["code"] in ("DW-03", "DW-04")]
    subjects = {(x["code"], x["subject"], x["severity"]) for x in f}
    assert ("DW-03", "dana@corp.example", "critical") in subjects and ("DW-03", "ian@corp.example", "high") in subjects
    assert ("DW-04", "portal.corp.example", "critical") in subjects
    csvr = client.get("/api/v1/darkweb/export.csv")
    assert csvr.status_code == 200 and "dana@corp.example" in csvr.text and "s3cret" not in csvr.text
    assert db.query(AuditLog).filter(AuditLog.action == "darkweb.import").count() == 1
    imp = d["imports"][0]["id"]
    assert client.delete(f"/api/v1/darkweb/import/{imp}", headers=H).status_code == 204
    assert db.query(DarkwebRecord).count() == 0


def test_import_is_admin_only_and_rejects_useless_files(db, client, login_as):
    login_as(["soc_analyst"])
    assert client.post("/api/v1/darkweb/import", headers=H, json={"filename": "r.csv", "content": CSV}).status_code == 403
    login_as(["platform_admin"])
    r = client.post("/api/v1/darkweb/import", headers=H, json={"filename": "r.csv", "content": "a,b\n1,2\n"})
    assert r.status_code == 422


HR_DOC = {"total": 120, "employees": 3, "users": 117, "third_parties": 4,
          "last_employee_compromised": (datetime.now(UTC) - timedelta(days=7)).isoformat(), "last_user_compromised": "2026-12-01T00:00:00.000Z",
          "data": {"employees_urls": [{"occurrence": 2, "type": "Employee", "url": "https://portal.corp.example/login?next=x"},
                                      {"occurrence": 1, "type": "Employee", "url": "https://auth.corp.example/password/reset/abcdefghijklmnopqrstuvwxyz123456"}],
                   "clients_urls": [{"occurrence": 90, "type": "User", "url": "https://shop.corp.example/"}]},
          "stealerFamilies": {"total": 3, "Lumma": 2, "RedLine": 1},
          "employeePasswords": {"totalPass": 3, "too_weak": {"qty": 1, "perc": 33}, "strong": {"qty": 2, "perc": 66}},
          "antiviruses": {"list": [{"count": 2, "name": "Windows Defender"}]}}


def test_free_domain_summary_and_finding(db, client, login_as, monkeypatch):
    calls = []

    def fake(method, url, headers=None, body=None):
        calls.append(url)
        return 200, json.dumps(HR_DOC).encode()
    monkeypatch.setattr(providers, "http", fake)
    out = darkweb.run_hr(db, "hudsonrock", {}, ["corp.example"], sleep=lambda s: None, accounts=[])
    assert "3 employee and 117 user" in out and calls == ["https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-domain?domain=corp.example"]
    darkweb.run_hr(db, "hudsonrock", {}, ["corp.example"], sleep=lambda s: None, accounts=[])
    assert len(calls) == 1                         # domain summary once a day
    login_as(["soc_analyst"])
    d = client.get("/api/v1/darkweb/detail").json()
    s = d["domains"][0]
    assert s["employees"] == 3 and s["employee_urls"][0]["url"] == "https://portal.corp.example/login"
    assert s["employee_urls"][1]["url"].endswith("/reset/…") and s["families"][0] == {"name": "Lumma", "count": 2}
    f = [x for x in client.get("/api/v1/alerts/queue").json()["findings"] if x["code"] == "DW-06"]
    assert len(f) == 1 and f[0]["severity"] == "critical" and f[0]["subject"] == "corp.example" and "does not name" in f[0]["title"]
    ev = client.get("/api/v1/darkweb/detail").json()["domain_events"]
    assert {e["who"] for e in ev} == {"employee", "user"} and ev[0]["likely_account"] == []


EMAIL_HIT = {"message": "This email address is associated with a computer that was infected by an info-stealer",
             "total_corporate_services": 5, "total_user_services": 200,
             "stealers": [{"total_corporate_services": 5, "total_user_services": 200, "date_compromised": (datetime.now(UTC) - timedelta(days=5)).strftime("%Y-%m-%dT%H:%M:%S.000Z"),
                           "computer_name": "PC-FIN-07", "operating_system": "Windows 10 (10.0.19045)", "malware_path": "C:\\\\Users\\\\x\\\\a.exe",
                           "antiviruses": ["Windows Defender"], "ip": "10.20.**.**", "top_passwords": ["a*****9"], "top_logins": ["d***@corp.example"]}]}


def test_staff_addresses_checked_one_by_one_without_key(db, client, login_as, monkeypatch):
    calls = []

    def fake(method, url, headers=None, body=None):
        calls.append((url, headers))
        if "search-by-domain" in url:
            return 200, json.dumps(HR_DOC).encode()
        if "dana" in url:
            return 200, json.dumps(EMAIL_HIT).encode()
        return 200, json.dumps({"message": "This email address is not associated with a computer infected by an info-stealer", "stealers": []}).encode()
    monkeypatch.setattr(providers, "http", fake)
    now = datetime.now(UTC)
    out = darkweb.run_hr(db, "hudsonrock", {"per_day": 2}, ["corp.example"], now=now, sleep=lambda s: None,
                         accounts=["dana@corp.example", "ian@corp.example", "zoe@corp.example"])
    assert "2 staff addresses checked, 1 new hits" in out and "1 waiting" in out
    assert all(h is None for _, h in calls)                              # no key, no headers sent
    assert [u for u, _ in calls][1] == "https://cavalier.hudsonrock.com/api/json/v2/osint-tools/search-by-email?email=dana%40corp.example"
    out = darkweb.run_hr(db, "hudsonrock", {"per_day": 2}, ["corp.example"], now=now + timedelta(minutes=1), sleep=lambda s: None,
                         accounts=["dana@corp.example", "ian@corp.example", "zoe@corp.example"])
    assert "0 staff addresses checked" in out                            # daily number used up
    rec = db.query(DarkwebRecord).filter(DarkwebRecord.kind == "stealer_log").one()
    assert rec.machine == "PC-FIN-07" and rec.severity == "critical" and rec.details["top_passwords"] == ["a*****9"]
    login_as(["soc_analyst"])
    f = [x for x in client.get("/api/v1/alerts/queue").json()["findings"] if x["code"] == "DW-03"]
    assert len(f) == 1 and f[0]["subject"] == "dana@corp.example" and "PC-FIN-07" in f[0]["title"]
    d = client.get("/api/v1/darkweb/detail").json()
    assert d["emails_checked"] == 2 and d["tiles"]["stolen_credentials"] == 1
    r = client.get("/api/v1/darkweb/records?account=dana@corp.example").json()["records"][0]
    assert r["details"]["os"].startswith("Windows 10") and r["details"]["corporate_logins"] == 5


def test_compromised_table_order_and_m365_links(db, client, login_as, monkeypatch):
    from cybersentinel.models import Alert, M365SigninSeen
    now = datetime.now(UTC)
    db.add(M365SigninSeen(account="itsupport@corp.example", ip="10.0.0.1", country="AE", first_seen=now, last_seen=now))
    db.add(Alert(source="m365", external_id="f1", ts=now - timedelta(days=1), rule_id="m365-signin-fail", rule_description="x",
                 level=5, severity="medium", rule_groups=["authentication_failed"], agent_name="Microsoft 365",
                 raw={"user": "Zed@corp.example"}))
    db.commit()
    old = {**EMAIL_HIT, "stealers": [{**EMAIL_HIT["stealers"][0], "date_compromised": "2024-10-29T19:25:47.000Z", "computer_name": "DELL",
                                      "top_passwords": ["N**********0"], "top_logins": ["i********@corp.example"]}]}
    calls = []

    def fake(method, url, headers=None, body=None):
        calls.append(url)
        if "search-by-domain" in url:
            return 200, json.dumps(HR_DOC | {"data": {**HR_DOC["data"], "all_urls": [{"url": "https://portal.corp.example", "type": "Employee", "occurrence": 1}]}}).encode()
        if "itsupport" in url:
            return 200, json.dumps(old).encode()
        return 200, json.dumps({"stealers": []}).encode()
    monkeypatch.setattr(providers, "http", fake)
    darkweb.run_hr(db, "hudsonrock", {}, ["corp.example"], sleep=lambda s: None)
    # failed sign-in accounts are looked up first
    emails = [u.split("email=")[1] for u in calls if "search-by-email" in u]
    assert emails[0] == "zed%40corp.example" and "itsupport%40corp.example" in emails
    login_as(["soc_analyst"])
    d = client.get("/api/v1/darkweb/detail").json()
    row = d["infections"][0]
    assert row["account"] == "itsupport@corp.example" and row["machine"] == "DELL" and row["severity"] == "medium"   # over a year old
    assert row["age_days"] > 365 and row["m365_active"] and row["top_passwords"] == ["N**********0"]
    assert d["domains"][0]["urls"] == [{"url": "https://portal.corp.example", "type": "employee", "count": 1}]
    csvr = client.get("/api/v1/darkweb/compromised.csv")
    assert "itsupport@corp.example" in csvr.text and "DELL" in csvr.text
    ident = client.get("/api/v1/identity/summary").json()
    assert ident["infostealer"][0]["account"] == "itsupport@corp.example"
