# ruff: noqa: E501
"""Email Security: SPF, DKIM, DMARC and MX checks of our own domains through DNS over HTTPS."""

import json
import urllib.parse
from datetime import UTC, datetime

from cybersentinel import emailsec
from cybersentinel.models import ConnectorStatus, Integration

NOW = datetime(2026, 12, 15, 8, 0, tzinfo=UTC)

GOOD = {
    ("corp.example", "MX"): ["0 corp-example.mail.protection.outlook.com."],
    ("corp.example", "TXT"): ['"v=spf1 include:spf.protection.outlook.com -all"', '"MS=ms123"'],
    ("_dmarc.corp.example", "TXT"): ['"v=DMARC1; p=reject; rua=mailto:dmarc@corp.example"'],
    ("selector1._domainkey.corp.example", "CNAME"): ["selector1-corp._domainkey.corp.onmicrosoft.com."],
    ("selector1._domainkey.corp.example", "TXT"): ['"v=DKIM1; k=rsa; " "p=MIIBIjANBgkq"'],
}
WEAK = {
    ("weak.example", "MX"): ["10 mx.weak.example."],
    ("weak.example", "TXT"): ['"v=spf1 include:a.example include:b.example ~all"'],
    ("_dmarc.weak.example", "TXT"): ['"v=DMARC1; p=none"'],
}


def fake(records: dict, calls: list | None = None):
    types = {v: k for k, v in emailsec.TYPES.items()}

    def http(method, url, headers=None, body=None, max_bytes=0):
        assert url.startswith(emailsec.DOH + "?")
        q = dict(urllib.parse.parse_qsl(url.split("?", 1)[1]))
        if calls is not None:
            calls.append(q["name"])
        got = records.get((q["name"], q["type"]))
        if got is None:
            return 200, json.dumps({"Status": 3}).encode()
        code = emailsec.TYPES[q["type"]]
        assert types[code] == q["type"]
        return 200, json.dumps({"Status": 0, "Answer": [{"name": q["name"], "type": code, "data": d} for d in got]}).encode()
    return http


def test_txt_pieces_are_joined():
    assert emailsec.txt('"v=DKIM1; k=rsa; " "p=ABC"') == "v=DKIM1; k=rsa; p=ABC"
    assert emailsec.txt("v=spf1 -all") == "v=spf1 -all"


def test_spf_and_dmarc_rules():
    assert emailsec.check_spf([])["state"] == "bad"
    assert emailsec.check_spf(["v=spf1 -all", "v=spf1 ~all"])["state"] == "bad"
    assert emailsec.check_spf(["v=spf1 mx +all"])["state"] == "bad"
    assert emailsec.check_spf(["v=spf1 mx ~all"])["state"] == "warn"
    assert emailsec.check_spf(["v=spf1 mx -all"])["state"] == "good"
    many = "v=spf1 " + " ".join(f"include:s{i}.example" for i in range(11)) + " -all"
    got = emailsec.check_spf([many])
    assert got["state"] == "bad" and got["lookups"] == 11
    assert emailsec.check_dmarc([])["state"] == "bad"
    assert emailsec.check_dmarc(["v=DMARC1; p=none; rua=mailto:x@corp.example"])["state"] == "warn"
    assert emailsec.check_dmarc(["v=DMARC1; p=reject; rua=mailto:x@corp.example"])["state"] == "good"
    assert emailsec.check_dmarc(["v=DMARC1; p=reject"])["state"] == "warn"           # no reports
    assert emailsec.check_dmarc(["v=DMARC1; p=reject; pct=50; rua=mailto:x@c.example"])["state"] == "warn"


def test_good_and_weak_domains_are_graded():
    good = emailsec.check_domain("corp.example", fake(GOOD))
    assert good["checks"]["mx"]["service"] == "Microsoft 365"
    assert good["checks"]["dkim"]["selectors"] == ["selector1"]
    assert good["checks"]["dkim"]["state"] == "good"
    assert good["grade"] == "A"
    weak = emailsec.check_domain("weak.example", fake(WEAK))
    assert weak["checks"]["spf"]["state"] == "warn" and weak["checks"]["dmarc"]["state"] == "warn"
    assert weak["checks"]["dkim"]["state"] == "warn"
    assert weak["grade"] == "D"
    none = emailsec.check_domain("bare.example", fake({}))
    assert none["grade"] == "F"


def test_run_stores_results_and_sends_only_record_names(db, login_as, client):
    db.add(Integration(name="email_dns", template="email_dns", enabled=True, settings={"domains": "corp.example, weak.example"},
                       secret_fields=[], updated_at=NOW, updated_by="t"))
    db.commit()
    calls: list = []
    msg = emailsec.run(db, "email_dns", {"domains": "corp.example, weak.example"}, http=fake({**GOOD, **WEAK}, calls), now=NOW)
    assert msg == "2 domain(s) checked, 1 need attention"
    assert all(c.endswith(("corp.example", "weak.example")) for c in calls)
    row = db.get(ConnectorStatus, "email_dns")
    assert [d["grade"] for d in row.detail["domains"]] == ["A", "D"]

    login_as(["soc_analyst"])
    r = client.get("/api/v1/email/summary")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["configured"] is True
    assert [d["domain"] for d in body["integrations"][0]["domains"]] == ["corp.example", "weak.example"]


def test_summary_before_setup_and_without_permission(login_as, client):
    login_as(["customer_viewer"])
    r = client.get("/api/v1/email/summary")
    assert r.status_code == 200 and r.json() == {"configured": False, "integrations": []}
    client.cookies.clear()
    assert client.get("/api/v1/email/summary").status_code == 401
