# ruff: noqa: E501
"""Microsoft 365 phase 2: mailbox rules, forwarding and SharePoint / OneDrive activity (Office 365 Management API)."""

import json
from datetime import UTC, datetime, timedelta

from cybersentinel.connectors import m365_activity as act

OWN = {"corp.example"}
T = "2026-12-06T10:00:00"


def ev(op, params=None, **kw):
    return {"Id": f"id-{op}-{len(str(params))}-{kw.get('ObjectId', '')}", "CreationTime": T, "Operation": op, "UserId": "Bob@corp.example",
            "ClientIP": "203.0.113.9:4433", "Parameters": [{"Name": k, "Value": v} for k, v in (params or {}).items()], **kw}


def test_exchange_rules():
    r = act.normalise_exchange(ev("New-InboxRule", {"Name": ".", "ForwardTo": "x@evil.example", "Identity": "bob@corp.example"}), OWN)
    assert r["rule_id"] == "m365-mail-fwd-ext" and r["level"] == 12 and "x@evil.example" in r["rule_description"] and r["src_ip"] == "203.0.113.9"
    r = act.normalise_exchange(ev("New-InboxRule", {"Name": "..", "MoveToFolder": "RSS Feeds", "Identity": "bob@corp.example"}), OWN)
    assert r["rule_id"] == "m365-mail-rule-hide" and r["level"] == 10
    r = act.normalise_exchange(ev("New-InboxRule", {"Name": "boss", "ForwardTo": "ann@corp.example"}), OWN)
    assert r["rule_id"] == "m365-mail-fwd-int" and r["level"] == 5
    assert act.normalise_exchange(ev("New-InboxRule", {"Name": "newsletters", "MoveToFolder": "News"}), OWN) is None
    r = act.normalise_exchange(ev("Set-Mailbox", {"Identity": "bob", "ForwardingSmtpAddress": "smtp:bob@gmail.example"}), OWN)
    assert r["rule_id"] == "m365-mail-fwd-ext"
    assert act.normalise_exchange(ev("Set-Mailbox", {"Identity": "bob", "ForwardingSmtpAddress": ""}), OWN) is None
    r = act.normalise_exchange(ev("Add-MailboxPermission", {"Identity": "ceo", "User": "bob", "AccessRights": "FullAccess"}), OWN)
    assert r["rule_id"] == "m365-mail-fullaccess" and r["severity"] == "high"
    assert act.normalise_exchange(ev("MailItemsAccessed"), OWN) is None


def test_sharepoint():
    events = [ev("AnonymousLinkCreated", ObjectId="https://x/doc.docx", SourceFileName="doc.docx"),
              ev("SharingInvitationCreated", ObjectId="https://x/a.xlsx", TargetUserOrGroupType="Guest", TargetUserOrGroupName="p@partner.example"),
              ev("FileMalwareDetected", ObjectId="https://x/bad.exe")]
    events += [ev("FileDownloaded", ObjectId=f"https://x/f{i}") for i in range(act.MASS)]
    rows = {r["rule_id"]: r for r in act.normalise_sharepoint(events)}
    assert set(rows) == {"m365-sp-anon", "m365-sp-guest", "m365-sp-malware", "m365-sp-massdl"}
    assert rows["m365-sp-massdl"]["raw"]["files"] == act.MASS and rows["m365-sp-malware"]["level"] == 12


def test_poll_starts_subscriptions_and_pages(monkeypatch):
    calls = []
    now = datetime(2026, 12, 6, 12, tzinfo=UTC)

    def fake(method, url, headers=None, body=None, max_bytes=0):
        calls.append((method, url))
        assert url.startswith("https://manage.office.com/api/v1.0/tid/")
        if url.endswith("subscriptions/list"):
            return 200, json.dumps([{"contentType": "Audit.SharePoint", "status": "enabled"}]).encode(), {}
        if "subscriptions/start" in url:
            return 200, b"{}", {}
        if "subscriptions/content" in url and "Audit.Exchange" in url and "page2" not in url:
            return 200, json.dumps([{"contentUri": "https://manage.office.com/api/v1.0/tid/activity/feed/audit/b1"}]).encode(), \
                {"nextpageuri": "https://manage.office.com/api/v1.0/tid/activity/feed/subscriptions/content?contentType=Audit.Exchange&page2"}
        if "subscriptions/content" in url:
            return 200, b"[]", {}
        if url.endswith("/audit/b1"):
            return 200, json.dumps([ev("New-InboxRule", {"Name": "x", "ForwardTo": "a@evil.example"})]).encode(), {}
        return 404, b"", {}
    monkeypatch.setattr(act, "http_with_headers", fake)
    cur = {}
    rows, info = act.poll("tok", "tid", cur, OWN, now)
    assert ("POST", "https://manage.office.com/api/v1.0/tid/activity/feed/subscriptions/start?contentType=Audit.Exchange") in calls
    assert info["enabled"] == ["Audit.Exchange", "Audit.SharePoint"] and [r["rule_id"] for r in rows] == ["m365-mail-fwd-ext"]
    assert cur["Audit.Exchange"] == now.isoformat()
    assert any("page2" in u for _, u in calls)
    # first window is at most 24 hours back
    assert (now - timedelta(hours=24)).strftime("%Y-%m-%dT%H%%3A%M%%3A%S") in next(u for _, u in calls if "content?" in u)


def test_missing_permission(monkeypatch):
    monkeypatch.setattr(act, "http_with_headers", lambda *a, **k: (401, b"", {}))
    try:
        act.poll("tok", "tid", {}, OWN)
    except act.NotPermitted as e:
        assert "ActivityFeed.Read" in str(e)
    else:
        raise AssertionError("expected NotPermitted")


def test_microsoft_unavailable_is_retried_with_its_error_shown(monkeypatch):
    body = json.dumps({"error": {"code": "AF50000", "message": "An internal server error occurred. Retry the request."}}).encode()
    calls = []

    def fake(method, url, headers=None, body_=None, max_bytes=0):
        calls.append((method, url))
        return 503, body, {}
    monkeypatch.setattr(act, "http_with_headers", lambda m, u, h=None, b=None, **k: fake(m, u, h, b))
    try:
        act.poll("tok", "tid", {}, OWN)
    except act.Unavailable as e:
        assert "503" in str(e) and "AF50000" in str(e)
    else:
        raise AssertionError("expected Unavailable")
    # the list call failed, but starting both subscriptions was still tried
    assert sum(1 for m, u in calls if m == "POST" and "subscriptions/start" in u) == 2


def test_one_content_type_failing_does_not_stop_the_other(monkeypatch):
    def fake(method, url, headers=None, body=None, max_bytes=0):
        if url.endswith("subscriptions/list"):
            return 200, json.dumps([{"contentType": c, "status": "enabled"} for c in act.CONTENT_TYPES]).encode(), {}
        if "Audit.Exchange" in url:
            return 503, b"", {}
        return 200, b"[]", {}
    monkeypatch.setattr(act, "http_with_headers", fake)
    rows, info = act.poll("tok", "tid", {}, OWN)
    assert info["events"] == {"Audit.Exchange": 0, "Audit.SharePoint": 0} and "503" in info["problems"]["Audit.Exchange"]


def test_slices_keep_progress_when_microsoft_times_out(monkeypatch):
    now = datetime(2026, 12, 6, 12, tzinfo=UTC)
    seen = []

    def fake(method, url, headers=None, body=None, max_bytes=0):
        if url.endswith("subscriptions/list"):
            return 200, json.dumps([{"contentType": "Audit.Exchange", "status": "enabled"}]).encode(), {}
        if "subscriptions/start" in url:
            return 200, b"{}", {}
        seen.append(url)
        return (504, b"", {}) if len(seen) == 3 else (200, b"[]", {})
    monkeypatch.setattr(act, "http_with_headers", fake)
    cur = {"Audit.Exchange": (now - timedelta(hours=5)).isoformat()}
    rows, info = act.poll("tok", "tid", cur, OWN, now)
    assert "504" in info["problems"]["Audit.Exchange"] and cur["Audit.Exchange"] == (now - timedelta(hours=3)).isoformat()
