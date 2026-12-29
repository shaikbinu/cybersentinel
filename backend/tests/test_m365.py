# ruff: noqa: E501  (test data)
"""Module 8: Microsoft 365 / Entra ID connector (read-only Microsoft Graph), its card and the M365 Security page."""

import json
from datetime import UTC, datetime, timedelta

from cybersentinel import incidents, integrations
from cybersentinel.connectors import lan, m365
from cybersentinel.models import Alert, AuditLog, ConnectorStatus, EgressHost, Incident, IncidentAlert, Integration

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
    assert m365.normalise_signin(signin("203.0.113.9", "bob@corp.example", code=0)) is None          # judged per account
    assert f["raw"]["reason"] == "wrong password" and f["raw"]["mfa"].startswith("not reached")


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
        if "/auditLogs/directoryAudits" in url:
            return 200, json.dumps({"value": [{"id": "d1", "activityDateTime": _iso(), "activityDisplayName": "Update user",
                                               "result": "success"}]}).encode()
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
    assert {"cloud_spray", "m365_account"} <= rules                    # spraying 6 accounts + the account that signed in
    ok = db.query(Alert).filter(Alert.rule_groups.any("authentication_success")).one()
    assert ok.rule_id == "m365-signin-spray" and ok.raw["facts"]["accounts_failing_from_address_1h"] == 6
    spray = db.query(Incident).filter(Incident.rule == "cloud_spray").one()
    assert spray.severity == "high" and "user0" not in spray.title + spray.summary
    acct = db.query(Incident).filter(Incident.rule == "m365_account").one()
    assert acct.severity == "critical" and "user3@corp.example" in acct.title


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
    assert status == {"mfa_policy": "fail", "legacy_auth": "fail", "admin_mfa": "fail", "user_mfa": "fail", "global_admins": "warn"}
    assert [c["status"] for c in s["checks"]][-1] == "warn" and all(c["steps"] for c in s["checks"])
    assert s["failed_signins"]["total"] == 1 and s["failed_signins"]["top_countries"] == [{"value": "NL", "count": 1}]


def test_card_validates_ids_and_requests_the_two_hosts(db, client, login_as):
    login_as(["platform_admin"])
    r = client.put("/api/v1/integrations/m365/settings", headers=H, json={"values": {"tenant_id": "corp.onmicrosoft.com"}})
    assert r.status_code == 400 and "GUID" in r.json()["detail"]
    assert client.put("/api/v1/integrations/m365/settings", headers=H, json={"values": {"tenant_id": T.upper(), "client_id": C}}).status_code == 200
    assert db.get(Integration, "m365").settings["tenant_id"] == T
    assert {e.host for e in db.query(EgressHost).all()} == {"login.microsoftonline.com", "graph.microsoft.com", "manage.office.com"}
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


NAT = "2.50.5.121"          # the organisation's shared address (public, so the allow-list accepts it)
EXT = "185.220.101.4"


def ok(ip, user, minutes=0, **extra):
    return {**signin(ip, user, code=0, minutes=minutes), **extra}


def fail(ip, user, minutes):
    return m365.normalise_signin(signin(ip, user, minutes=minutes))


def test_shared_office_address_is_not_an_alert(db):
    """The #103 case: many users fail now and then and sign in from the office NAT. Nothing is critical."""
    lan.store_alerts(db, [fail(NAT, f"user{i}@corp.example", 30 + i) for i in range(8)]
                     + [fail(NAT, "user1@corp.example", 20 + i) for i in range(6)])
    db.commit()
    rows = m365.judge_successes(db, [ok(NAT, f"user{i}@corp.example", minutes=5) for i in range(8)], {})
    db.commit()
    assert rows == []
    org = m365.org_addresses(db, {})
    assert NAT in org and "8 accounts" in org.why(NAT)
    # a later success from the office for an account that failed 6 times: still normal
    assert m365.judge_successes(db, [ok(NAT, "user1@corp.example")], {}) == []
    # the allow-list works too
    assert "allow-list" in m365.org_addresses(db, {"org_addresses": "198.51.100.0/28"}).why("198.51.100.3")


def test_success_after_failures_of_the_same_account_from_a_new_address(db):
    m365.judge_successes(db, [ok(NAT, "bob@corp.example", minutes=600)], {})     # bob's usual address
    lan.store_alerts(db, [fail(EXT, "bob@corp.example", 50 - i) for i in range(5)])
    db.commit()
    rows = m365.judge_successes(db, [ok(EXT, "bob@corp.example", minutes=2), ok(EXT, "bob@corp.example", minutes=1)], {})
    assert len(rows) == 1                                                            # one per account, address, day
    r = rows[0]
    assert r["rule_id"] == "m365-signin-afterfail" and r["level"] == 12 and "bob" not in r["rule_description"]
    assert r["raw"]["facts"]["failures_for_account_1h"] == 5 and r["raw"]["facts"]["address_new_for_account"]
    assert lan.store_alerts(db, rows) == 1 and lan.store_alerts(db, rows) == 0
    db.commit()
    # another account succeeding from EXT without failures of its own, and only one account failing there: no alert
    assert m365.judge_successes(db, [ok(EXT, "carol@corp.example")], {}) == []
    # bob again from EXT, now a known address for bob: no alert even after more failures
    lan.store_alerts(db, [fail(EXT, "bob@corp.example", 10 - i) for i in range(6)])
    db.commit()
    assert m365.judge_successes(db, [ok(EXT, "bob@corp.example")], {}) == []


def test_risky_or_anonymous_success_is_critical(db):
    rows = m365.judge_successes(db, [ok(EXT, "dan@corp.example", riskLevelDuringSignIn="none",
                                        riskEventTypes_v2=["anonymizedIPAddress"])], {})
    assert rows[0]["rule_id"] == "m365-signin-risk" and "anonymising" in rows[0]["rule_description"]


def test_old_per_address_alerts_are_lowered_and_their_incident_closed(db):
    now = datetime.now(UTC)
    old = []
    for i in range(3):
        r = m365.normalise_signin(signin(NAT, f"user{i}@corp.example"))
        r.update(rule_id="m365-signin-ok", level=12, severity="critical", external_id=f"signin:old{i}",
                 rule_groups=["m365", "signin", "authentication_success"],
                 rule_description=f"Microsoft 365 sign-in succeeded from {NAT} after 39 failed sign-in(s) from that address in 24 hours")
        old.append(r)
    lan.store_alerts(db, old)
    inc = Incident(title="x", severity="critical", status="new", rule="high_level", dedup_key="high_level:m365-signin-ok:Microsoft 365",
                   summary="", agent_name="Microsoft 365", mitre_ids=[], alert_count=3, first_seen=now, last_seen=now,
                   created_by="system", created_at=now, updated_at=now)
    db.add(inc)
    db.flush()
    for a in db.query(Alert).all():
        db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
    db.commit()
    incidents.run(db)
    db.refresh(inc)
    assert inc.status == "false_positive" and "per account" in inc.resolution
    assert {(a.rule_id, a.level) for a in db.query(Alert).all()} == {("m365-signin-old", 3)}
    actions = [x.action for x in db.query(AuditLog).all()]
    assert "alert.reclassify" in actions and "incident.auto_close" in actions
    assert incidents.run(db).get("closed") is None                                   # nothing left to do


def test_failed_signins_table_and_export(db, client, login_as):
    _setup(db)
    m365.judge_successes(db, [ok(EXT, "eve@corp.example", minutes=60)], {})
    lan.store_alerts(db, [fail(EXT, "eve@corp.example", 5), fail(NAT, "=cmd@corp.example", 3)])
    db.commit()
    login_as(["soc_analyst"])
    rows = client.get("/api/v1/identity/failed-signins").json()["rows"]
    by = {r["account"]: r for r in rows}
    assert by["eve@corp.example"]["success_after"] is False and by["eve@corp.example"]["reason"] == "wrong password"
    assert by["eve@corp.example"]["src_ip"] == EXT and by["eve@corp.example"]["country"] == "NL"
    m365.judge_successes(db, [ok(EXT, "eve@corp.example")], {})
    db.commit()
    rows = client.get("/api/v1/identity/failed-signins").json()["rows"]
    eve = next(r for r in rows if r["account"] == "eve@corp.example")
    assert eve["success_after"] and eve["success_after_same_address"]
    r = client.get("/api/v1/identity/failed-signins?format=csv")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert "Source address" in r.text and "'=cmd@corp.example" in r.text
    assert db.query(AuditLog).filter(AuditLog.action == "identity.export").count() == 1


def test_sync_accounts_are_labelled_not_counted_as_admins_without_mfa():
    from cybersentinel.routers.identity import checks
    c = checks({"mfa": {"users": 10, "without_mfa": 2, "admins": 3,
                        "admins_without_mfa": ["Sync_DC01_abc@corp.onmicrosoft.com"]},
                "conditional_access": {"enabled": 0, "mfa_all_users": False, "blocks_legacy_auth": False}})
    by = {x["key"]: x for x in c}
    assert by["admin_mfa"]["status"] == "pass" and by["sync_accounts"]["status"] == "warn"
    assert "by design" in by["sync_accounts"]["text"] and "Directory Synchronization Accounts" in by["sync_accounts"]["steps"]
    assert c[0]["status"] == "fail"


def test_allow_list_on_the_card_is_validated(db, client, login_as):
    login_as(["platform_admin"])
    url = "/api/v1/integrations/m365/settings"
    assert client.put(url, headers=H, json={"values": {"org_addresses": "10.0.0.1"}}).status_code == 400
    assert client.put(url, headers=H, json={"values": {"org_addresses": "2.0.0.0/8"}}).status_code == 400
    assert client.put(url, headers=H, json={"values": {"org_addresses": f"{NAT}, 94.200.10.0/28"}}).status_code == 200
    assert db.get(Integration, "m365").settings["org_addresses"] == f"{NAT}, 94.200.10.0/28"


def test_incident_evidence_is_counts_and_rows_only(db):
    lan.store_alerts(db, [fail(EXT, f"u{i}@corp.example", 5) for i in range(3)])
    db.commit()
    e = m365.evidence(db.query(Alert).all())
    assert e["failed_signins"] == 3 and e["accounts"] == 3 and e["addresses"] == [EXT] and e["countries"] == ["NL"]
    assert e["failure_reasons"] == {"wrong password": 3} and e["lockouts"] == 0 and len(e["rows"]) == 3
    assert m365.evidence([]) is None


def fail_at(ip, user, minutes, code=50126, country="BR", reason="x"):
    raw = signin(ip, user, code=code, minutes=minutes)
    raw["status"]["failureReason"] = reason
    raw["location"] = {"countryOrRegion": country}
    return m365.normalise_signin(raw)


def test_slow_attempts_on_one_account_open_one_incident_then_escalate_on_success(db):
    """The itsupport@ case: lockouts from several countries spread over hours, below the 30-minute rules."""
    m365.judge_successes(db, [ok(NAT, f"staff{i}@corp.example", minutes=900) for i in range(6)], {})   # learn the office
    lan.store_alerts(db, [fail_at("185.220.101.3", "itsupport@corp.example", 600, 50053, "DE", "The account is locked"),
                          fail_at("177.10.1.1", "itsupport@corp.example", 400, 50126, "BR"),
                          fail_at("2a12:bec4:1b74:ab70::1", "itsupport@corp.example", 200, 50053, "US",
                                  "Sign-in was blocked because it came from an IP address with malicious activity"),
                          fail_at(NAT, "staff1@corp.example", 100, 50053, "AE", "locked")])           # office lockout: normal
    db.commit()
    blocked = db.query(Alert).filter(Alert.raw["errorCode"].astext == "50053", Alert.src_ip == "2a12:bec4:1b74:ab70::1").one()
    assert blocked.raw["reason"] == "blocked: malicious address"
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "m365_account").one()               # staff1 has none
    assert inc.severity == "medium" and inc.dedup_key.count(":") == 1
    assert inc.title == ("Account under attack: itsupport@corp.example - 3 failed sign-ins from 3 addresses in 3 "
                         "countries (24 h)")
    assert "smart lockout" in inc.summary and "malicious address" in inc.summary
    # a success from an outside address without MFA: critical, same incident
    # a record that is silent about MFA (the v1.0 sign-in log) is not "no MFA": high, and it says so
    quiet = m365.judge_successes(db, [ok("45.9.20.9", "itsupport@corp.example", minutes=2)], {})[0]
    assert quiet["level"] == 10 and quiet["rule_description"].endswith("MFA not recorded")
    assert quiet["raw"]["facts"]["mfa_satisfied"] is None and quiet["raw"]["facts"]["mfa_source"] == "not recorded"
    rows = m365.judge_successes(db, [ok("45.9.20.1", "itsupport@corp.example", minutes=1,
                                        authenticationRequirement="singleFactorAuthentication")], {})
    assert rows[0]["rule_id"] == "m365-signin-afterattack" and rows[0]["level"] == 12
    assert rows[0]["raw"]["facts"]["mfa_satisfied"] is False and rows[0]["raw"]["facts"]["mfa_source"] == "sign-in log"
    assert rows[0]["raw"]["mfa"].startswith("not asked for")
    lan.store_alerts(db, rows)
    db.commit()
    incidents.run(db)
    db.refresh(inc)
    assert db.query(Incident).filter(Incident.rule == "m365_account").count() == 1
    assert inc.severity == "critical" and inc.title.startswith("Suspicious sign-in to itsupport@corp.example: succeeded from an outside")
    # with MFA satisfied the same success is high, not critical
    mfa = ok("45.9.20.2", "itsupport@corp.example")
    mfa["status"]["additionalDetails"] = "MFA requirement satisfied by claim in the token"
    assert m365.judge_successes(db, [mfa], {})[0]["level"] == 10
    strong = ok("45.9.20.3", "itsupport@corp.example", authenticationRequirement="multiFactorAuthentication")
    assert m365.judge_successes(db, [strong], {})[0]["raw"]["facts"]["mfa_satisfied"] is True
    step = ok("45.9.20.4", "itsupport@corp.example", authenticationRequirement="singleFactorAuthentication",
              authenticationDetails=[{"authenticationMethod": "Previously satisfied", "succeeded": True,
                                      "authenticationStepRequirement": "Multifactor authentication",
                                      "authenticationStepResultDetail": "MFA requirement satisfied by claim in the token"}])
    assert m365.mfa_state(step) == (True, "sign-in log")


def test_stored_sign_ins_get_their_mfa_result_read_again(db, monkeypatch):
    """Sign-ins judged before the MFA result was collected are fetched once more, by their id, from the beta log."""
    m365.judge_successes(db, [ok(NAT, "kim@corp.example", minutes=900)], {})
    lan.store_alerts(db, [fail_at("177.10.1.1", "kim@corp.example", 400, 50126, "BR"),
                          fail_at("2a12:bec4:1b74:ab70::1", "kim@corp.example", 300, 50053, "US", "locked"),
                          fail_at("185.220.101.3", "kim@corp.example", 200, 50053, "DE", "locked")])
    db.commit()
    rows = m365.judge_successes(db, [ok("45.9.20.1", "kim@corp.example", minutes=1),
                                     ok("45.9.20.2", "kim@corp.example", minutes=2)], {})
    for r in rows:                                          # as stored before this change: no source, "False"
        r["raw"]["facts"].pop("mfa_source")
        r["raw"]["facts"]["mfa_satisfied"] = False
    lan.store_alerts(db, rows)
    db.commit()
    asked = []

    def fake_get(token, url):
        asked.append(url)
        if len(asked) == 1:
            return {"authenticationRequirement": "multiFactorAuthentication", "status": {"errorCode": 0}}
        raise RuntimeError("Microsoft Graph answered 404")

    monkeypatch.setattr(m365, "_get", fake_get)
    assert len(rows) == 2
    assert m365.backfill_mfa(db, "tok") == 2 and all(u.startswith(m365.GRAPH_BETA + "/auditLogs/signIns/") for u in asked)
    got = sorted(str(a.raw["facts"]["mfa_satisfied"]) + ":" + a.raw["facts"]["mfa_source"]
                 for a in db.query(Alert).filter(Alert.rule_groups.any("authentication_success")).all())
    assert got == ["None:not recorded", "True:sign-in log"]
    assert m365.backfill_mfa(db, "tok") == 0                # each one is asked for once


def test_a_dropped_connection_keeps_the_sign_ins_already_read_again(db, monkeypatch):
    """One failed request must not lose the batch: what was read is kept and the rest is asked for next time."""
    m365.judge_successes(db, [ok(NAT, "lee@corp.example", minutes=900)], {})
    lan.store_alerts(db, [fail_at("177.10.1.1", "lee@corp.example", 400, 50126, "BR"),
                          fail_at("2a12:bec4:1b74:ab70::1", "lee@corp.example", 300, 50053, "US", "locked"),
                          fail_at("185.220.101.3", "lee@corp.example", 200, 50053, "DE", "locked")])
    db.commit()
    rows = m365.judge_successes(db, [ok("45.9.20.1", "lee@corp.example", minutes=1),
                                     ok("45.9.20.2", "lee@corp.example", minutes=2)], {})
    lan.store_alerts(db, rows)
    db.commit()
    calls = []

    def flaky(token, url):
        calls.append(url)
        if len(calls) == 2:
            raise ConnectionResetError("Remote end closed connection without response")
        if len(calls) == 3:
            raise RuntimeError("Microsoft Graph answered 400 for /beta/auditLogs/signIns/x: bad request")
        return {"authenticationRequirement": "singleFactorAuthentication", "status": {"errorCode": 0}}

    monkeypatch.setattr(m365, "_get", flaky)
    assert m365.backfill_mfa(db, "tok") == 1                # the second request dropped: one kept
    assert m365.backfill_mfa(db, "tok") == 0                # refused with 400: not marked, asked for again later
    assert m365.backfill_mfa(db, "tok") == 1
    assert m365.backfill_mfa(db, "tok") == 0

def test_emergency_account_any_attempt_is_an_incident(db):
    s = {"never_use_accounts": None}
    assert m365.is_never_use("emergency@corp.example", m365.never_use_patterns(s))
    assert not m365.is_never_use("bob@corp.example", m365.never_use_patterns(s))
    assert m365.is_never_use("bob@corp.example", m365.never_use_patterns({"never_use_accounts": "bob@corp.example"}))
    rows = m365.judge_successes(db, [ok(NAT, "emergency@corp.example")], {})
    assert rows[0]["rule_id"] == "m365-signin-neveruse" and rows[0]["level"] == 12


def test_admin_from_outside_and_impossible_travel(db):
    first = ok(NAT, "boss@corp.example", minutes=60)
    first["location"] = {"countryOrRegion": "AE"}
    m365.judge_successes(db, [first], {})
    later = ok("45.9.20.9", "boss@corp.example")
    later["location"] = {"countryOrRegion": "US"}
    rows = m365.judge_successes(db, [later], {}, admins={"boss@corp.example"})
    ids = {b["id"] for b in rows[0]["raw"]["basis"]}
    assert {"admin", "travel"} <= ids and rows[0]["level"] == 10 and "boss" not in rows[0]["rule_description"]


def test_directory_audit_events():
    ga = m365.normalise_audit({"id": "a1", "activityDateTime": _iso(), "activityDisplayName": "Add member to role",
                               "category": "RoleManagement", "result": "success",
                               "initiatedBy": {"user": {"userPrincipalName": "admin@corp.example", "ipAddress": "45.9.20.9"}},
                               "targetResources": [{"userPrincipalName": "new@corp.example", "modifiedProperties": [
                                   {"displayName": "Role.DisplayName", "newValue": '"Global Administrator"'}]}]})
    assert ga["level"] == 12 and ga["rule_description"] == "Entra ID: Directory role assigned: Global Administrator"
    assert ga["raw"]["user"] == "new@corp.example" and ga["raw"]["by"] == "admin@corp.example" and "new@" not in ga["rule_description"]
    c = m365.normalise_audit({"id": "a2", "activityDateTime": _iso(), "activityDisplayName": "Consent to application", "result": "success"})
    assert c["rule_id"] == "m365-dir-consent" and c["level"] == 10
    f = m365.normalise_audit({"id": "a3", "activityDateTime": _iso(), "activityDisplayName": "Delete conditional access policy", "result": "failure"})
    assert f["level"] == 4
    assert m365.normalise_audit({"id": "a4", "activityDateTime": _iso(), "activityDisplayName": "Update user", "result": "success"}) is None


def test_weaker_posture_is_an_alert():
    old = {"security_defaults": True, "conditional_access": {"mfa_all_users": True, "blocks_legacy_auth": False}}
    new = {"at": _iso(), "security_defaults": False, "conditional_access": {"mfa_all_users": False, "blocks_legacy_auth": False}}
    assert {a["rule_description"] for a in m365.posture_changes(old, new)} == {
        "Entra ID: Security defaults were turned off",
        "Entra ID: The Conditional Access policy requiring MFA for all users was turned off or removed"}
    assert m365.posture_changes({}, new) == []


def test_card_validates_emergency_accounts(db, client, login_as):
    login_as(["platform_admin"])
    url = "/api/v1/integrations/m365/settings"
    assert client.put(url, headers=H, json={"values": {"never_use_accounts": "a b"}}).status_code == 400
    assert client.put(url, headers=H, json={"values": {"never_use_accounts": "Emergency, bg1@corp.example"}}).status_code == 200
    assert db.get(Integration, "m365").settings["never_use_accounts"] == "emergency, bg1@corp.example"


def test_account_titles_mfa_unknown_names_and_merge_of_daily_duplicates(db):
    from cybersentinel.models import ConnectorStatus as CS
    db.add(CS(name="m365", detail={"posture": {"mfa": {"users_without_mfa": ["victim@corp.example"]}}}))
    lan.store_alerts(db, [fail_at(f"45.9.20.{i}", "victim@corp.example", 30 + i, 50126, c) for i, c in enumerate("BR US FR".split())]
                     + [fail_at(f"45.9.21.{i}", "zz-made-up@corp.example", 30 + i, 50034, c) for i, c in enumerate("BR US".split())])
    now = datetime.now(UTC)
    old = Incident(title="old", severity="medium", status="new", rule="m365_account",
                   dedup_key=f"m365_account:{incidents.external_ref('victim@corp.example')}:2026-12-05", summary="",
                   agent_name="Microsoft 365", mitre_ids=[], alert_count=0, first_seen=now - timedelta(days=1),
                   last_seen=now - timedelta(hours=30), created_by="system", created_at=now, updated_at=now)
    db.add(old)
    db.commit()
    incidents.run(db)
    incs = {i.title: i for i in db.query(Incident).filter(Incident.status == "new").all()}
    v = next(i for t, i in incs.items() if "victim" in t)
    assert v.id == old.id and v.severity == "high"                       # merged into the existing one, kept open
    assert v.title.startswith("Account under attack has no MFA: victim@corp.example - 3 failed sign-ins")
    u = next(i for t, i in incs.items() if "does not exist" in t)
    assert "zz-made-up" not in u.title and u.severity == "medium"
    assert db.query(Incident).filter(Incident.rule == "m365_account").count() == 2


def test_alerts_queue_threats_findings_and_detail(db, client, login_as):
    from cybersentinel.models import ConnectorStatus as CS
    db.add(CS(name="m365", detail={"posture": {"at": _iso(), "security_defaults": False,
                                               "conditional_access": {"total": 0, "enabled": 0, "mfa_all_users": False, "blocks_legacy_auth": False},
                                               "mfa": {"users": 10, "without_mfa": 4, "admins": 1, "admins_without_mfa": [],
                                                       "users_without_mfa": ["victim@corp.example"]}}}))
    lan.store_alerts(db, [fail_at(f"45.9.20.{i}", "victim@corp.example", 30 + i, 50126, c) for i, c in enumerate("BR US FR".split())])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "m365_account").one()
    assert inc.code == "ID-01" and inc.subject == "victim@corp.example"
    login_as(["soc_analyst"])
    q = client.get("/api/v1/alerts/queue").json()
    t = q["threats"][0]
    assert t["code"] == "ID-01" and t["subject"] == "victim@corp.example" and t["source"] == "Microsoft 365" and t["category"] == "Identity"
    assert q["counts"]["high"] == 1
    assert {f["code"] for f in q["findings"]} >= {"PS-01", "PS-02", "PS-03", "PS-04"}
    assert client.get("/api/v1/alerts/queue?q=nomatch").json()["threats"] == []
    assert client.get("/api/v1/alerts/queue?category=Network").json()["threats"] == []
    d = client.get(f"/api/v1/incidents/{inc.id}").json()
    assert d["about"]["code"] == "ID-01" and d["about"]["steps"] and sorted(d["facts"]["countries"]) == ["BR", "FR", "US"]
    assert d["facts"]["addresses"][0].startswith("45.9.20.")
    from cybersentinel.connectors import m365_activity as act
    row = act.normalise_exchange({"Id": "1", "CreationTime": _iso(), "Operation": "New-InboxRule", "UserId": "victim@corp.example",
                                  "Parameters": [{"Name": "ForwardTo", "Value": "x@evil.example"}]}, {"corp.example"})
    lan.store_alerts(db, [row])
    db.commit()
    ms = client.get("/api/v1/identity/summary").json()["mail_share"]
    assert ms[0]["rule_id"] == "m365-mail-fwd-ext" and ms[0]["kind"] == "Mailbox" and ms[0]["user"] == "victim@corp.example"
    dash = client.get("/api/v1/identity/summary").json()["dashboard"]
    assert dash["tiles"]["attacked_accounts"] == 1 and dash["tiles"]["failed"] == 3 and dash["tiles"]["mfa_coverage"] == 60
    assert len(dash["trend"]) == 7 and sum(d["failed"] for d in dash["trend"]) == 3 and dash["gaps"][0]["severity"] == "high"
    s = client.get("/api/v1/identity/summary").json()["analytics"]
    assert s["failed"] == 3 and s["top_users"][0]["account"] == "victim@corp.example" and s["top_users"][0]["failed_from"] == 3


def test_mailbox_feed_backs_off_when_microsoft_is_unavailable(db, monkeypatch):
    from cybersentinel.connectors import m365_activity as act
    db.add(EgressHost(host="manage.office.com", status="approved", requested_by="t", requested_at=datetime.now(UTC)))
    db.commit()
    monkeypatch.setattr(m365, "_token_for", lambda *a, **k: "tok")
    monkeypatch.setattr(act, "own_domains", lambda get: {"corp.example"})

    def boom(*a, **k):
        raise act.Unavailable("Microsoft answered 503 (AF50000: busy); will retry")
    monkeypatch.setattr(act, "poll", boom)
    first, _ = m365._activity(db, {}, {"tenant_id": "t"}, "g", {}, {})
    assert first["state"] == "retrying" and first["fails"] == 1 and "AF50000" in first["message"]
    second, _ = m365._activity(db, {}, {"tenant_id": "t"}, "g", {}, {"activity": first})
    wait = datetime.fromisoformat(second["retry_at"]) - datetime.fromisoformat(second["at"])
    assert second["fails"] == 2 and wait.total_seconds() == 600 and second["since"] == first["since"]
