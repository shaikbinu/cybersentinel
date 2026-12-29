# ruff: noqa: E501  (test data)
"""Verdicts and the Needs-action queue: network alerts belong to the real host, blocked-only web threats are handled
automatically unless the same computer shows something else, VPN logins from a known site, the person's override."""

from datetime import UTC, datetime, timedelta

from cybersentinel import incidents, verdict
from cybersentinel.connectors import clear_ndr, fortigate, lan
from cybersentinel.models import AuditLog, ConnectorStatus, Endpoint, Incident, IncidentAlert

H = {"X-CS-Request": "1"}
_n = iter(range(1, 10_000))


def ndr(src, dst, sig, tactic, proto="smb", minutes=1, sensor="suricata"):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    i = next(_n)
    return clear_ndr.normalise({"_id": f"v{i}", "@timestamp": t.isoformat(), "event_type": "alert", "host": sensor,
                                "src_ip": src, "dest_ip": dst, "app_proto": proto,
                                "alert": {"signature": sig, "signature_id": 3000 + i, "severity": 2,
                                          "metadata": {"mitre_tactic_name": [tactic]}}})


def web(src, host, action="blocked", minutes=1):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    return fortigate.normalise("utm/webfilter", {"eventtime": str(int(t.timestamp() * 1e9)), "action": action,
                                                 "catdesc": "Malicious Websites", "cat": 26, "hostname": host,
                                                 "srcip": src, "dstip": "203.0.113.80", "policyid": 4,
                                                 "sessionid": next(_n)}, "ATH-FW-01")


def edr(host, ip):
    row = ndr(ip, "8.8.8.8", "x", "Execution")
    row.update(source="sentinelone", agent_name=host, agent_ip=ip, level=10, severity="high", rule_id="s1-threat",
               rule_description="Malicious process blocked", rule_groups=["sentinelone"], external_id=f"s1-{next(_n)}")
    return row


def _run(db):
    incidents.run(db)
    verdict.refresh(db, force=True)


def test_network_attack_chain_is_per_host_and_ignores_informational_signatures(db, monkeypatch):
    monkeypatch.setattr("cybersentinel.ndr_findings.dns_servers", lambda db: {"172.16.30.20", "172.16.30.40"})
    rows = [ndr("172.16.30.40", "8.8.8.8", "ET INFO External IP Lookup Domain in DNS Lookup (ipinfo .io)", "Discovery", "dns"),
            ndr("172.16.30.20", "8.8.8.8", "ET DYN_DNS DNS Query to DynDNS Domain *.ddns .net", "Command_And_Control", "dns"),
            ndr("172.16.11.210", "172.16.30.51", "ET INFO SMB2 NT Create AndX Request For a DLL File - Possible Lateral Movement", "Lateral_Movement")]
    lan.store_alerts(db, rows)
    db.commit()
    incidents.run(db)
    assert db.query(Incident).filter(Incident.rule == "attack_chain").count() == 0          # no "suricata" incident
    lan.store_alerts(db, [ndr("172.16.11.210", "172.16.30.51", "ET EXPLOIT Something", "Execution"),
                          ndr("172.16.11.210", "172.16.30.51", "ET TROJAN Something", "Command_And_Control"),
                          ndr("172.16.11.210", "172.16.30.51", "ET MALWARE Other", "Persistence")])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "attack_chain").one()
    assert inc.agent_name == "172.16.11.210" and "Several attack stages on 172.16.11.210" == inc.title


def test_blocked_web_threat_is_handled_unless_the_pc_shows_more(db, client, login_as):
    lan.store_alerts(db, [web("172.16.11.38", h) for h in ("a.bad", "b.bad", "c.bad")]
                     + [web("172.16.11.84", h) for h in ("a.bad", "b.bad", "c.bad")])
    db.add(Endpoint(source="sentinelone", external_id="9", name="PC-84", ip="172.16.11.84", status="active",
                    updated_at=datetime.now(UTC), details={"last_user": "CORP\\nurse1"}))
    lan.store_alerts(db, [edr("PC-84", "172.16.11.84")])
    db.commit()
    _run(db)
    a = db.query(Incident).filter(Incident.subject == "172.16.11.38").one()
    b = db.query(Incident).filter(Incident.subject == "172.16.11.84").one()
    assert a.verdict == "expected" and a.handled_auto and "blocked every request" in a.handled_reason
    assert b.verdict == "likely" and not b.handled_auto
    assert any("PC-84" in e["text"] and "nurse1" in e["text"] for e in b.verdict_evidence)
    assert any(e["source"] == "SentinelOne" for e in b.verdict_evidence)
    assert db.query(AuditLog).filter(AuditLog.action == "incident.auto_handled").count() == 1
    assert incidents.open_count(db) == 2                # the SentinelOne threat is an incident of its own
    login_as(["soc_lead"])
    q = client.get("/api/v1/incidents/queue").json()
    assert q["needs_action"] == 2 and q["handled"] == 1
    assert [i["id"] for i in client.get("/api/v1/incidents?queue=handled").json()] == [a.id]
    r = client.post(f"/api/v1/incidents/{a.id}/needs-action", headers=H)
    assert r.status_code == 200 and not r.json()["handled_auto"]
    verdict.refresh(db, force=True)
    db.refresh(a)
    assert not a.handled_auto and a.handled_override and a.verdict == "expected"    # never handled again
    login_as(["soc_analyst"])
    assert client.post(f"/api/v1/incidents/{a.id}/needs-action", headers=H).status_code in (200, 403)


def _vpn_ok(user, remote, minutes=1):
    t = datetime.now(UTC) - timedelta(minutes=minutes)
    ok = fortigate.normalise("event/vpn", {"eventtime": str(int(t.timestamp() * 1e9)), "logid": "1", "devname": "ATH-FW-01",
                                           "action": "tunnel-up", "user": user, "remip": remote,
                                           "tunneltype": "ssl-tunnel", "sessionid": next(_n)}, "ATH-FW-01")
    ok.update(rule_id="fgt-vpn-login-ok", level=12, severity="critical")
    return ok


def test_vpn_login_after_failures_needs_check_unless_trusted_or_seen_before(db):
    from cybersentinel.models import Integration
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name="fortigate", last_success=now, detail={"snapshot": {"ipsec": [
        {"name": "HABTOORIMPZ", "peer": "94.57.99.173", "up": 1, "total": 1}]}}))
    lan.store_alerts(db, [_vpn_ok("Ashley.2664", "94.57.99.201")])
    db.commit()
    _run(db)
    inc = db.query(Incident).filter(Incident.rule == "high_level").one()
    assert inc.verdict == "check" and not inc.handled_auto                       # near a peer is not proof
    assert any("HABTOORIMPZ" in e["text"] for e in inc.verdict_evidence)
    db.add(Integration(name="fortigate", enabled=True, settings={"trusted_ranges": "94.57.99.0/24, bad"}, secret_fields=[]))
    db.commit()
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "expected" and inc.handled_auto and "94.57.99.0/24" in inc.verdict_reason
    # seen before from the same address (more than a day earlier) also counts
    lan.store_alerts(db, [_vpn_ok("Bob.1", "198.51.100.9", minutes=3 * 24 * 60), _vpn_ok("Bob.1", "198.51.100.9", minutes=2)])
    db.commit()
    ctx = verdict.Context(db, datetime.now(UTC))
    assert ctx.vpn_history({"Bob.1"}, "198.51.100.9", datetime.now(UTC) - timedelta(hours=24)) == ["Bob.1"]


def test_sensor_incident_split_keeps_the_lateral_movement_signal(db, monkeypatch):
    monkeypatch.setattr("cybersentinel.ndr_findings.dns_servers", lambda db: {"172.16.30.20", "172.16.30.40"})
    now = datetime.now(UTC)
    rows = [ndr("172.16.11.210", "172.16.30.51", "ET INFO SMB2 NT Create AndX Request For a DLL File - Possible Lateral Movement", "Lateral_Movement"),
            ndr("172.16.11.210", "172.16.30.51", "ET INFO Powershell Command With Encoded Argument Over SMB - Likely Lateral Movement", "Lateral_Movement"),
            ndr("172.16.30.40", "8.8.8.8", "ET INFO External IP Lookup Domain in DNS Lookup (ipinfo .io)", "Discovery", "dns"),
            ndr("172.16.9.60", "172.16.30.20", "ET INFO SMB2 NT Create AndX Request For a DLL File - Possible Lateral Movement", "Lateral_Movement")]
    lan.store_alerts(db, rows)
    old = Incident(title="Several attack stages on suricata", severity="high", status="new", rule="attack_chain",
                   dedup_key="attack_chain:suricata", code="EP-03", subject="suricata", summary="", agent_name="suricata",
                   mitre_ids=[], alert_count=4, first_seen=now, last_seen=now, created_by="system", created_at=now, updated_at=now)
    db.add(old)
    db.flush()
    from cybersentinel.models import Alert
    for a in db.query(Alert).all():
        db.add(IncidentAlert(incident_id=old.id, alert_id=a.id))
    db.commit()
    _run(db)
    db.refresh(old)
    assert old.status == "false_positive" and old.alert_count == 0 and "re-assigned" in old.resolution
    lat = db.query(Incident).filter(Incident.rule == "lateral_movement").one()          # only .210: .9.60 only reached a DC
    assert lat.agent_name == "172.16.11.210" and lat.code == "NET-17" and lat.alert_count == 2 and lat.severity == "high"
    assert lat.verdict == "check" and not lat.handled_auto and "172.16.30.51" in lat.title
    assert db.query(AuditLog).filter(AuditLog.action == "incident.split").count() == 1


def _wazuh(host, desc, level=10, groups=("vulnerability-detector",), minutes=5):
    row = ndr("172.16.30.99", "8.8.8.8", "x", "Execution", minutes=minutes)
    row.update(source="wazuh", agent_name=host, agent_ip=None, src_ip=None, level=level,
               severity="high" if level >= 10 else "low", rule_id=f"w{next(_n)}", rule_description=desc,
               rule_groups=list(groups), external_id=f"wz-{next(_n)}")
    return row


def _incident(db, title, code, rule="spread", subject=None, link=True):
    now = datetime.now(UTC)
    inc = Incident(title=title, severity="high", status="new", rule=rule, dedup_key=f"{rule}:{title}", code=code,
                   subject=subject, summary="", mitre_ids=[], alert_count=0, first_seen=now, last_seen=now,
                   created_by="system", created_at=now, updated_at=now)
    db.add(inc)
    db.flush()
    from cybersentinel.models import Alert
    for a in db.query(Alert).all() if link else []:
        db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
        inc.alert_count += 1
    db.commit()
    return inc


def test_vulnerability_is_patch_needed_and_routine_alerts_never_make_it_malicious(db):
    from cybersentinel.models import AdComputer, Kev
    hosts = ("SRV-APP1", "SRV-APP2", "SRV-DB1")
    lan.store_alerts(db, [_wazuh(h, "CVE-2026-112756 affects Windows Server 2019") for h in hosts]
                     + [_wazuh(h, "Logon failure - Unknown user or bad password", level=8, groups=("windows", "authentication_failed"))
                        for h in hosts for _ in range(3)]
                     + [_wazuh("SRV-APP1", "Windows application error event", level=9, groups=("windows",))])
    db.commit()
    inc = _incident(db, "CVE-2026-112756 affects Windows Server 2019 on 3 hosts", "EP-04")
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "patch" and not inc.handled_auto and inc.verdict_score == 35 + 10    # servers, not exploited
    assert not any(e.get("strong") for e in inc.verdict_evidence)
    # exploited in the wild (CISA KEV) and on a domain controller: higher priority, still "Patch needed"
    db.add(Kev(cve="CVE-2026-112756", ransomware=True))
    db.add(AdComputer(dn="CN=SRV-DB1", name="srv-db1", os="Windows Server 2019", is_dc=True, updated_at=datetime.now(UTC)))
    db.commit()
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "patch" and inc.verdict_score == 90
    assert any(e["source"] == "CISA KEV" and "ransomware" in e["text"] for e in inc.verdict_evidence)


def test_routine_endpoint_alerts_do_not_raise_but_serious_ones_do(db):
    lan.store_alerts(db, [web("172.16.11.38", h) for h in ("a.bad", "b.bad", "c.bad")])
    db.add(Endpoint(source="wazuh", external_id="7", name="PC-38", ip="172.16.11.38", status="active",
                    updated_at=datetime.now(UTC), details={}))
    lan.store_alerts(db, [_wazuh("PC-38", "Logon failure - Unknown user or bad password", level=8,
                                 groups=("windows", "authentication_failed")) for _ in range(7)])
    db.commit()
    _run(db)
    inc = db.query(Incident).filter(Incident.subject == "172.16.11.38").one()
    assert inc.verdict == "expected" and inc.handled_auto                    # logon failures are not evidence
    lan.store_alerts(db, [_wazuh("PC-38", "Ransomware behaviour detected", level=13, groups=("windows",))])
    db.commit()
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "likely" and not inc.handled_auto


def test_ai_score_can_raise_attention_but_never_hide(db, client, login_as):
    import json

    from cybersentinel import ai_risk
    from cybersentinel.models import AiRequest, IncidentNote
    assert ai_risk.parse('thinking... {"score": 140, "agreement": "HIGHER", "needs_human": 1, "reasons": ["a", " ", "b"]}') \
        == {"score": 100, "agreement": "higher", "needs_human": True, "reasons": ["a", "b"]}
    assert ai_risk.parse("no json") is None and ai_risk.parse('{"score": "x"}') is None
    lan.store_alerts(db, [web("172.16.11.38", h) for h in ("a.bad", "b.bad", "c.bad")]
                     + [web("172.16.11.39", h) for h in ("a.bad", "b.bad", "c.bad")])
    db.commit()
    _run(db)
    a = db.query(Incident).filter(Incident.subject == "172.16.11.38").one()
    b = db.query(Incident).filter(Incident.subject == "172.16.11.39").one()
    assert a.handled_auto and b.handled_auto
    assert ai_risk.pick(db) is not None and "rule_verdict" in ai_risk.prompt(db, a)[0]

    def answer(inc, d):
        row = AiRequest(username="system", purpose=ai_risk.PURPOSE, object_type="incident", object_id=str(inc.id),
                        status="ok", model="local", prompt="p", prompt_sha256="0" * 64, response=json.dumps(d), trigger="auto")
        db.add(row)
        db.flush()
        return ai_risk.apply(db, inc, row)

    r = answer(a, {"score": 82, "agreement": "higher", "needs_human": False, "reasons": ["Same host contacted 3 sites."]})
    assert r["raised"] and not a.handled_auto and a.ai_score == 82
    assert answer(b, {"score": 5, "agreement": "lower", "needs_human": False, "reasons": []})["raised"] is False
    db.commit()
    assert b.handled_auto and b.status == "new"                                 # a low score never closes anything
    assert db.query(IncidentNote).filter(IncidentNote.incident_id == a.id, IncidentNote.text.like("Back on Needs action%")).count() == 1
    assert db.query(AuditLog).filter(AuditLog.action == "incident.ai_raised").count() == 1
    verdict.refresh(db, force=True)
    db.refresh(a)
    assert not a.handled_auto and ai_risk.held_by_ai(a)                         # the rules do not hide it again
    assert ai_risk.pick(db) is None                                             # both scored on the current basis
    login_as(["soc_lead"])
    rows = client.get("/api/v1/incidents?queue=needs_action").json()
    assert rows[0]["id"] == a.id and rows[0]["risk"] == 82 and rows[0]["ai_agreement"] == "higher"


def test_a_sign_in_that_succeeded_without_mfa_is_not_called_stopped(db):
    """The alert is about a sign-in that went through. The verdict must say so, not that MFA stopped it."""
    row = _wazuh("Microsoft 365", "Microsoft 365 sign-in succeeded from an outside address", groups=("m365",))
    row.update(source="m365", src_ip="203.0.113.9", rule_groups=["m365", "signin", "authentication_success"],
               raw={"user": "user@corp.example", "facts": {"mfa_satisfied": False}})
    lan.store_alerts(db, [row])
    db.commit()
    inc = _incident(db, "Suspicious sign-in to user@corp.example: succeeded from an outside address after attempts "
                        "on the same account in 24 hours (failures from 7 different outside addresses), MFA not "
                        "satisfied", "ID-02", rule="m365_account", subject="user@corp.example")
    verdict.refresh(db, force=True)
    db.refresh(inc)
    # a record that is silent about MFA is not proof of a sign-in without MFA
    assert inc.verdict == "check" and "does not say whether MFA was done" in inc.verdict_reason
    from cybersentinel.models import Alert
    a = db.query(Alert).filter(Alert.source == "m365").one()
    a.raw = {**a.raw, "facts": {"mfa_satisfied": False, "mfa_source": "sign-in log"}}
    db.commit()
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "likely" and inc.verdict_confidence == 75
    assert "succeeded" in inc.verdict_reason and "shows no MFA" in inc.verdict_reason
    assert "stopped" not in inc.verdict_reason
    assert inc.verdict_action.startswith("Phone the user now.") and "Conditional Access" in inc.verdict_action


def test_one_web_incident_per_computer_and_the_attention_view(db, client, login_as):
    """Visits to bad sites days apart stay one incident per computer, older doubles are merged, and the first view
    lists only the Fast path and Alert lanes (and what is not scored yet)."""
    lan.store_alerts(db, [web("172.16.11.38", h) for h in ("a.bad", "b.bad", "c.bad")])
    db.commit()
    incidents.run(db)
    first = db.query(Incident).filter(Incident.rule == "web_threat").one()
    first.last_seen = datetime.now(UTC) - timedelta(days=3)          # the computer was quiet for three days
    db.commit()
    lan.store_alerts(db, [web("172.16.11.38", h) for h in ("d.bad", "e.bad", "f.bad")])
    db.commit()
    incidents.run(db)
    assert db.query(Incident).filter(Incident.rule == "web_threat").count() == 1
    db.refresh(first)
    assert first.alert_count == 6
    # a double from before the change: same computer, opened on another day, nobody touched it
    dup = _incident(db, "172.16.11.38 reached a malicious site through ATH-FW-01", "NET-02", rule="web_threat",
                    subject="172.16.11.38", link=False)
    dup.dedup_key = first.dedup_key
    moved = [r.alert_id for r in db.query(IncidentAlert).filter(IncidentAlert.incident_id == first.id).limit(3)]
    db.query(IncidentAlert).filter(IncidentAlert.alert_id.in_(moved)).update({"incident_id": dup.id})
    dup.alert_count, first.alert_count = 3, 3
    db.commit()
    assert incidents.consolidate(db, None, datetime.now(UTC)).get("merged") == 1
    db.commit()
    db.refresh(dup)
    db.refresh(first)
    assert dup.status == "resolved" and f"Merged into #{first.id}" in dup.resolution and dup.alert_count == 0
    assert first.status == "new" and first.severity == "high" and first.alert_count == 6
    assert "reached a malicious site" in first.title
    assert incidents.consolidate(db, None, datetime.now(UTC)).get("merged") is None       # nothing left to merge
    # the attention view
    first.lane, first.handled_auto = "alert", False
    waiting = _incident(db, "Something for working hours", "EP-01", rule="high_level", subject="PC-1", link=False)
    waiting.lane = "queue"
    unscored = _incident(db, "Not scored yet", "EP-01", rule="high_level", subject="PC-2", link=False)
    db.commit()
    login_as(["soc_lead"])
    ids = {i["id"] for i in client.get("/api/v1/incidents?state=open&queue=attention").json()}
    assert ids == {first.id, unscored.id}
    q = client.get("/api/v1/incidents/queue").json()
    assert q["attention"] == 2 and q["needs_action"] == 3

def test_blocked_repeats_are_handled_and_patching_has_its_own_tab(db, client, login_as):
    """A few dozen blocked requests to one site are handled automatically until they pass the number a person looks
    at; vulnerabilities are counted and listed apart from what needs action."""
    lan.store_alerts(db, [web("172.16.11.40", "ads.bad") for _ in range(25)])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "web_threat").one()
    assert "keeps trying" in inc.title
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "expected" and inc.handled_auto
    inc.alert_count = verdict.BEACON_KEEP
    db.commit()
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "check" and not inc.handled_auto and "calling home" in inc.verdict_reason
    job = _incident(db, "CVE-2026-0001 affects Example Server on PC-1", "EP-01", rule="high_level", subject="PC-1",
                    link=False)
    verdict.refresh(db, force=True)
    db.refresh(job)
    assert job.verdict == "patch"
    login_as(["soc_lead"])
    q = client.get("/api/v1/incidents/queue").json()
    assert q["needs_action"] == 1 and q["patch"] == 1
    assert [i["id"] for i in client.get("/api/v1/incidents?state=open&queue=patch").json()] == [job.id]
    assert [i["id"] for i in client.get("/api/v1/incidents?state=open&queue=needs_action").json()] == [inc.id]


def test_a_sign_in_flagged_only_for_its_place_is_handled_when_it_passed_mfa(db):
    """A new country alone, with MFA passed, is most likely travel; without MFA it stays with a person."""
    from cybersentinel.models import Alert
    row = _wazuh("Microsoft 365", "Microsoft 365 sign-in succeeded from a country new for that account (IN, before: "
                 "AE)", groups=("m365", "signin", "authentication_success", "basis_newcountry"))
    row.update(source="m365", src_ip="203.0.113.9",
               raw={"user": "user@corp.example", "country": "IN", "facts": {"mfa_satisfied": True}})
    lan.store_alerts(db, [row])
    db.commit()
    inc = _incident(db, "Suspicious sign-in to user@corp.example: succeeded from a country new for that account "
                        "(IN, before: AE)", "ID-02", rule="m365_account", subject="user@corp.example")
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "expected" and inc.handled_auto and "(IN)" in inc.verdict_reason
    a = db.query(Alert).filter(Alert.source == "m365").one()
    a.raw = {**a.raw, "facts": {"mfa_satisfied": False}}
    db.commit()
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "check" and not inc.handled_auto


def test_incidents_with_one_root_cause_are_one_issue_and_leave_it_when_they_show_more(db, client, login_as):
    """Sign-ins from abroad with a password alone, in a tenant that enforces no MFA, are one issue on the queue with
    the incidents under it. Nothing is closed; an incident that shows more than the cause explains lists alone."""
    from cybersentinel.models import Alert
    incs = []
    for n, u in enumerate(("a", "b", "c")):                 # an alert belongs to one incident: one sign-in each
        row = _wazuh("Microsoft 365", "Microsoft 365 sign-in succeeded from a country new for that account (IN, "
                     "before: AE)", groups=("m365", "signin", "authentication_success", "basis_newcountry"))
        row.update(source="m365", src_ip=f"203.0.113.{9 + n}", raw={"user": f"{u}@corp.example", "country": "IN",
                   "facts": {"mfa_satisfied": False, "mfa_source": "sign-in log"}})
        lan.store_alerts(db, [row])
        db.commit()
        inc = _incident(db, f"Suspicious sign-in to {u}@corp.example: succeeded from a country new for that account "
                            "(IN, before: AE)", "ID-02", rule="m365_account", subject=f"{u}@corp.example", link=False)
        a = db.query(Alert).filter(Alert.src_ip == f"203.0.113.{9 + n}").one()
        db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
        inc.alert_count = 1
        db.commit()
        incs.append(inc)
    verdict.refresh(db, force=True)
    for i in incs:
        db.refresh(i)
    assert {i.cause for i in incs} == {None}                # the tenant's MFA posture is not known: no cause named
    db.add(ConnectorStatus(name="m365", last_success=datetime.now(UTC), detail={"posture": {
        "security_defaults": False, "conditional_access": {"enabled": 0, "mfa_all_users": False}}}))
    db.commit()
    verdict.refresh(db, force=True)
    for i in incs:
        db.refresh(i)
    assert {i.cause for i in incs} == {"m365_mfa_not_enforced"}
    assert all(i.verdict == "check" and not i.handled_auto and i.status == "new" for i in incs)   # still open
    login_as(["soc_lead"])
    got = client.get("/api/v1/incidents/issues").json()["issues"]
    assert len(got) == 1 and got[0]["key"] == "m365_mfa_not_enforced" and got[0]["incidents"] == 3
    assert got[0]["subjects"] == ["a@corp.example", "b@corp.example", "c@corp.example"] and got[0]["fix"]
    assert client.get("/api/v1/incidents?state=open&queue=needs_action").json() == []
    under = client.get("/api/v1/incidents?state=open&cause=m365_mfa_not_enforced").json()
    assert {i["id"] for i in under} == {i.id for i in incs}
    assert len(client.get("/api/v1/incidents?state=open").json()) == 3          # "All open" still lists each one
    q = client.get("/api/v1/incidents/queue").json()
    assert (q["needs_action"], q["issues"], q["grouped"], q["incidents_open"]) == (1, 1, 3, 3)
    # one of them reaches the Fast path lane: it lists alone, and two incidents are too few to be an issue
    incs[0].lane = "fast"
    db.commit()
    verdict.refresh(db, force=True)
    for i in incs:
        db.refresh(i)
    assert {i.cause for i in incs} == {None}
    assert len(client.get("/api/v1/incidents?state=open&queue=needs_action").json()) == 3
    assert client.get("/api/v1/incidents/issues").json()["issues"] == []


def test_a_merge_moves_every_alert_and_never_closes_an_incident_a_person_holds(db):
    """An alert belongs to one incident, so a merge moves the links. Copying them conflicted on every row and the
    delete that followed lost the evidence; and an incident somebody works on was closed under them."""
    from cybersentinel.models import Alert
    rows = []
    for _ in range(3):
        r = _wazuh("Microsoft 365", "Microsoft 365 sign-in failed", groups=("m365", "signin", "authentication_failed"))
        r.update(source="m365", src_ip="198.51.100.7", raw={"user": "kim@corp.example"})
        rows.append(r)
    lan.store_alerts(db, rows)
    db.commit()
    alerts = db.query(Alert).order_by(Alert.id).all()
    incs = []
    for n, key in enumerate(("m365_account:abc", "m365_account:abc:2026-12-01", "m365_account:abc:2026-12-02")):
        inc = _incident(db, f"Account under attack: kim@corp.example ({n})", "ID-01", rule="m365_account",
                        subject="kim@corp.example", link=False)
        inc.dedup_key, inc.alert_count = key, 1
        db.add(IncidentAlert(incident_id=inc.id, alert_id=alerts[n].id))
        incs.append(inc)
    incs[2].assignee = "ana"                                 # a person has the newest one
    db.commit()
    assert incidents.consolidate(db, None, datetime.now(UTC)).get("merged") == 2
    db.commit()
    for i in incs:
        db.refresh(i)
    keep = incs[2]
    assert keep.status == "new" and keep.assignee == "ana" and keep.alert_count == 3
    assert db.query(IncidentAlert).filter(IncidentAlert.incident_id == keep.id).count() == 3
    assert db.query(IncidentAlert).count() == 3              # nothing lost, nothing doubled
    assert [i.status for i in incs[:2]] == ["resolved", "resolved"]
    assert incidents.consolidate(db, None, datetime.now(UTC)).get("merged") is None


def test_the_verdict_still_sees_the_one_visit_that_got_through_among_many_blocked(db):
    """Only the newest alerts of a large incident are read. The ones that decide the verdict are added however old."""
    rows = [web("172.16.11.77", "old.bad", action="passthrough", minutes=50)]
    rows += [web("172.16.11.77", "x.bad", minutes=m) for m in (1, 2, 3)]
    assert "allowed" in rows[0]["rule_groups"]
    lan.store_alerts(db, rows)
    db.commit()
    inc = _incident(db, "172.16.11.77 reached a malicious site through ATH-FW-01", "NET-02", rule="web_threat",
                    subject="172.16.11.77")
    got = verdict._alerts(db, inc, limit=3)
    assert len(got) == 4 and any("allowed" in a.rule_groups for a in got)
    assert len(verdict._alerts(db, inc, limit=500)) == 4


def test_alerts_stored_late_and_alerts_just_under_the_level_still_open_incidents(db):
    """An alert whose own time is older than the look-back window (an outage caught up) is evaluated when it is
    stored; a tenant change or an unblocked firewall detection at level 10 or 11 opens an incident on its own."""
    from cybersentinel.models import Alert
    late = _wazuh("SRV-OLD", "Rootkit detected", level=13, groups=("attack",), minutes=300)
    lan.store_alerts(db, [late])
    db.commit()
    out = incidents.run(db)
    assert out.get("late_alerts") == 1
    inc = db.query(Incident).filter(Incident.rule == "high_level", Incident.agent_name == "SRV-OLD").one()
    assert inc.alert_count == 1
    assert incidents.run(db).get("late_alerts") is None      # linked now: not read again

    now = datetime.now(UTC)

    def a(source, level, groups, raw=None, **kw):
        return Alert(source=source, level=level, rule_groups=list(groups), raw=raw or {}, ts=now, rule_id="r",
                     rule_description="d", mitre_ids=[], **kw)

    consent = a("m365", 10, ("m365", "audit", "app_consent"))
    rows = [consent, a("m365", 10, ("m365", "signin", "authentication_success")),
            a("fortigate", 10, ("fortigate", "ips"), {"action": "detected"}),
            a("fortigate", 10, ("fortigate", "ips", "blocked"), {"action": "dropped"}),
            a("paloalto", 10, ("paloalto", "web", "malicious_site", "allowed")),
            a("clear_ndr", 10, ("suricata",)), a("fortigate", 12, ("fortigate", "ips"), {"action": "detected"})]
    near = incidents._near_threshold(rows, 12)
    assert near == [rows[0], rows[2]]
    visit = a("paloalto", 10, ("paloalto", "web", "malicious_site", "allowed"), {"hostname": "evil.example"},
              src_ip="172.16.11.90", agent_name="PA-01")
    found = list(incidents._web_threat([visit], now + timedelta(minutes=1)))
    assert len(found) == 1 and found[0].severity == "high" and "Palo Alto" in found[0].summary
