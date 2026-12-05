# ruff: noqa: E501  (test data)
"""Module 8: Microsoft 365 / Entra ID connector (read-only Microsoft Graph), its card and the Identity Security page."""

import json
from datetime import UTC, datetime, timedelta

from cybersentinel import incidents, integrations
from cybersentinel.connectors import lan, m365
from cybersentinel.models import ConnectorStatus, EgressHost, Incident, Integration

H = {"X-CS-Request": "1"}
T = "0a1b2c3d-1111-2222-3333-444455556666"
C = "9f8e7d6c-aaaa-bbbb-cccc-ddddeeeeffff"
_n = iter(range(1, 10_000))


def _iso(minutes=1):
    return (datetime.now(UTC) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")


def signin(ip, user, code=50126, minutes=1):
    return {"id": f"s{next(_n)}", "createdDateTime": _iso(minutes), "userPrincipalName": user, "ipAddress": ip,
            "appDisplayName": "Office 365 Exchange Online", "clientAppUsed": "Browser",
            "status": {"errorCode": code, "failureReason": "x"}, "location": {"countryOrRegion": "NL", "city": "Amsterdam"}}


def test_normalisation():
    a = m365.normalise_alert({"id": "da1", "createdDateTime": _iso(), "severity": "high", "status": "new", "category": "InitialAccess",
                              "title": "Suspicious inbox forwarding rule", "serviceSource": "microsoftDefenderForOffice365",
                              "mitreTechniques": ["T1114.003"], "evidence": [{"userAccount": {"userPrincipalName": "ceo@corp.example"}},
                                                                            {"ipAddress": "198.51.100.7"}]})
    assert a["level"] == 12 and a["severity"] == "critical" and a["src_ip"] == "198.51.100.7" and a["raw"]["users"] == ["ceo@corp.example"]
    assert "ceo@" not in a["rule_description"] and a["mitre_ids"] == ["T1114.003"]
    assert m365.normalise_alert({"id": "x", "createdDateTime": _iso(), "severity": "high", "status": "resolved"})["level"] == 8
    r = m365.normalise_risk({"id": "r1", "detectedDateTime": _iso(), "riskEventType": "unfamiliarFeatures", "riskLevel": "medium",
                             "riskState": "atRisk", "userPrincipalName": "a@corp.example", "ipAddress": "203.0.113.4"})
    assert r["level"] == 10 and r["raw"]["user"] == "a@corp.example" and "a@corp" not in r["rule_description"]
    f = m365.normalise_signin(signin("203.0.113.9", "bob@corp.example"))
    assert f["level"] == 5 and "authentication_failed" in f["rule_groups"] and f["raw"]["user"] == "bob@corp.example"
    assert "bob" not in f["rule_description"] and f["agent_name"] == "Microsoft 365"
    assert m365.normalise_signin(signin("203.0.113.9", "bob@corp.example", code=50074)) is None      # MFA prompt: routine
    assert m365.normalise_signin(signin("203.0.113.9", "bob@corp.example", code=0))["rule_id"] == "m365-signin-ok"


def _setup(db):
    r = integrations.row(db, "m365")
    r.settings = {"tenant_id": T, "client_id": C}
    r.secret_fields, r.enabled = ["client_secret"], True
    for h in ("login.microsoftonline.com", "graph.microsoft.com"):
        db.add(EgressHost(host=h, status="approved", requested_by="t", requested_at=datetime.now(UTC)))
    db.commit()


def test_poll_reads_graph_skips_unlicensed_parts_and_flags_a_success_after_failures(db, monkeypatch):
    _setup(db)
    assert m365.ready(db)
    calls = []
    fails = [signin("203.0.113.9", f"user{i}@corp.example", minutes=5) for i in range(6)]

    def fake_http(method, url, headers=None, body=None, max_bytes=0):
        calls.append((method, url, headers))
        if "oauth2" in url:
            assert method == "POST" and b"client_secret=s3cret" in body and "/" + T + "/" in url
            return 200, json.dumps({"access_token": "tok", "expires_in": 3600}).encode()
        assert headers["Authorization"] == "Bearer tok" and method == "GET"
        if "/identityProtection/" in url:
            return 403, json.dumps({"error": {"message": "requires Entra ID P2"}}).encode()
        if "/security/alerts_v2" in url:
            return 200, json.dumps({"value": []}).encode()
        if "/auditLogs/signIns" in url and "errorCode+eq+0" in url:
            return 200, json.dumps({"value": [signin("203.0.113.9", "user3@corp.example", code=0, minutes=0)]}).encode()
        if "/auditLogs/signIns" in url:
            return 200, json.dumps({"value": fails}).encode()
        if "identitySecurityDefaults" in url:
            return 200, json.dumps({"isEnabled": False}).encode()
        if "conditionalAccess" in url:
            return 200, json.dumps({"value": [{"state": "enabled", "grantControls": {"builtInControls": ["mfa"]},
                                               "conditions": {"users": {"includeUsers": ["All"]}, "clientAppTypes": ["all"]}}]}).encode()
        if "userRegistrationDetails" in url:
            return 200, json.dumps({"value": [{"userPrincipalName": "admin@corp.example", "isAdmin": True, "isMfaRegistered": False, "userType": "member"},
                                              {"userPrincipalName": "u@corp.example", "isAdmin": False, "isMfaRegistered": True, "userType": "member"}]}).encode()
        if "directoryRoles" in url:
            return 200, json.dumps({"value": [{"displayName": "Global Administrator", "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
                                               "members": [{"id": "1"}]}]}).encode()
        raise AssertionError(url)

    monkeypatch.setattr(m365, "http", fake_http)
    m365._token["value"] = None
    m365._last_posture[0] = None
    d = m365.poll(db, {"client_secret": "s3cret"})
    assert d["new_alerts"] == 7 and d["skipped"] and d["skipped"][0].startswith("risk: 403")
    assert all(u.startswith(("https://login.microsoftonline.com/", "https://graph.microsoft.com/")) for _, u, _ in calls)
    assert d["posture"]["mfa"]["admins_without_mfa"] == ["admin@corp.example"] and d["posture"]["roles"]["global_admins"] == 1
    incidents.run(db)
    rules = {i.rule for i in db.query(Incident).all()}
    assert {"cloud_spray", "high_level"} <= rules                      # spraying 6 accounts + the success (level 12)
    spray = db.query(Incident).filter(Incident.rule == "cloud_spray").one()
    assert spray.severity == "high" and "user0" not in spray.title + spray.summary


def test_identity_page(db, client, login_as):
    _setup(db)
    db.add(ConnectorStatus(name="m365", last_success=datetime.now(UTC), detail={"posture": {
        "at": "x", "missing": [], "security_defaults": False,
        "conditional_access": {"total": 1, "enabled": 1, "report_only": 0, "mfa_all_users": False, "blocks_legacy_auth": False},
        "mfa": {"users": 10, "without_mfa": 3, "admins": 2, "admins_without_mfa": ["admin@corp.example"]},
        "roles": {"global_admins": 6, "privileged_roles": {}}}}))
    lan.store_alerts(db, [m365.normalise_signin(signin("203.0.113.9", "bob@corp.example"))])
    db.commit()
    login_as(["soc_analyst"])
    s = client.get("/api/v1/identity/summary").json()
    status = {c["key"]: c["status"] for c in s["checks"]}
    assert status == {"mfa_policy": "fail", "legacy_auth": "warn", "admin_mfa": "fail", "user_mfa": "fail", "global_admins": "warn"}
    assert s["failed_signins"]["total"] == 1 and s["failed_signins"]["top_countries"] == [{"value": "NL", "count": 1}]


def test_card_validates_ids_and_requests_the_two_hosts(db, client, login_as):
    login_as(["platform_admin"])
    r = client.put("/api/v1/integrations/m365/settings", headers=H, json={"values": {"tenant_id": "corp.onmicrosoft.com"}})
    assert r.status_code == 400 and "GUID" in r.json()["detail"]
    assert client.put("/api/v1/integrations/m365/settings", headers=H, json={"values": {"tenant_id": T.upper(), "client_id": C}}).status_code == 200
    assert db.get(Integration, "m365").settings["tenant_id"] == T
    assert {e.host for e in db.query(EgressHost).all()} == {"login.microsoftonline.com", "graph.microsoft.com"}
    assert integrations.approved_hosts(db) == []          # never on the intel worker's list


def test_test_button_takes_a_fresh_token_and_names_the_endpoint(db, monkeypatch):
    from cybersentinel import vault
    _setup(db)
    tokens = iter(["old", "new"])
    seen = []

    def fake_http(method, url, headers=None, body=None, max_bytes=0):
        if "oauth2" in url:
            return 200, json.dumps({"access_token": next(tokens), "expires_in": 3600}).encode()
        seen.append(headers["Authorization"])
        if "/auditLogs/" in url:
            return 403, json.dumps({"error": {"message": "Insufficient privileges to complete the operation."}}).encode()
        return 200, json.dumps({"value": [{"displayName": "Corp"}]}).encode()

    monkeypatch.setattr(m365, "http", fake_http)
    monkeypatch.setattr(vault, "read_kv", lambda path: {"client_secret": "s"})
    m365._token["value"] = None
    m365._token_for({"client_secret": "s"}, {"tenant_id": T, "client_id": C})        # cached before consent
    ok, msg, _ = m365.connection_test(db)
    assert ok and set(seen) == {"Bearer new"}                                         # the test never reuses it
    assert "sign-in logs (403 on /auditLogs/signIns: Insufficient privileges" in msg and "Connected to Corp" in msg
    assert m365._token["value"] is None                                               # a 403 drops the cached token
