# ruff: noqa: E501  (test data)
"""Ways an alert or an incident that needs attention could be lost or played down, found by a code audit. Each test
holds one of them shut."""

from datetime import UTC, datetime, timedelta

from cybersentinel import incidents, intel, platform_health, verdict
from cybersentinel.connectors import clear_ndr, fortigate, lan, m365
from cybersentinel.models import (
    Alert,
    ConnectorStatus,
    Incident,
    IncidentAlert,
    IncidentNote,
    Integration,
    M365SigninSeen,
)

from .test_m365 import EXT, ok, signin
from .test_network_incidents import vpn
from .test_verdict import _incident, _vpn_ok, _wazuh, ndr

H = {"X-CS-Request": "1"}


def test_a_vpn_incident_is_judged_on_every_login_and_an_open_question_is_not_history(db):
    """The newest login alone decided: a login from a trusted site explained an unknown one in the same incident. And
    a login that sits in an open incident made its own address "known" a day later."""
    db.add(Integration(name="fortigate", enabled=True, settings={"trusted_ranges": "94.57.99.0/24"}, secret_fields=[]))
    lan.store_alerts(db, [_vpn_ok("Ashley.2664", "94.57.99.201", minutes=1), _vpn_ok("Mallory.9", "203.0.113.50", minutes=30)])
    db.commit()
    inc = _incident(db, "VPN logins after failures on ATH-FW-01", "NET-05", rule="high_level", subject="ATH-FW-01")
    ctx = verdict.Context(db, datetime.now(UTC))
    v = verdict.judge(inc, verdict._alerts(db, inc), ctx)
    assert v.verdict == "check" and "203.0.113.50" in v.reason and "Mallory.9" in v.reason
    assert "Ashley" not in v.reason                                    # the explained login is not the question

    lan.store_alerts(db, [_vpn_ok("Bob.1", "198.51.100.9", minutes=3 * 24 * 60)])
    db.commit()
    before = datetime.now(UTC) - timedelta(hours=24)
    assert ctx.vpn_history({"Bob.1"}, "198.51.100.9", before) == ["Bob.1"]
    old = db.query(Alert).filter(Alert.src_ip == "198.51.100.9").first()
    db.add(IncidentAlert(incident_id=inc.id, alert_id=old.id))
    db.commit()
    assert ctx.vpn_history({"Bob.1"}, "198.51.100.9", before) == []     # part of an open, unsettled incident
    inc.handled_auto = True
    db.commit()
    assert ctx.vpn_history({"Bob.1"}, "198.51.100.9", before) == ["Bob.1"]


def test_an_expired_indicator_does_not_make_a_known_bad_incident_less_serious(db):
    from cybersentinel.models import Indicator
    live = _wazuh("ATH-FW-01", "traffic allowed", groups=("fortigate",))
    live.update(source="fortigate", src_ip="45.88.186.7")
    stopped = _wazuh("ATH-FW-01", "traffic denied", groups=("fortigate", "blocked"))
    stopped.update(source="fortigate", src_ip="147.90.219.36")
    lan.store_alerts(db, [live, stopped])
    db.commit()
    inc = _incident(db, "x", "NET-01", rule="known_bad_ip", subject="ATH-FW-01")
    inc.dedup_key, inc.severity = "known_bad_ip:ATH-FW-01", "low"

    def lists(*ips):
        return intel.Matcher([Indicator(source="feed", kind="ip", value=ip, severity="high", description="c2") for ip in ips])

    incidents._refresh_bad(db, inc, lists("45.88.186.7", "147.90.219.36"))
    assert inc.severity == "high" and "2 addresses" in inc.title
    title = inc.title
    incidents._refresh_bad(db, inc, lists("147.90.219.36"))            # the address that got through left the list
    assert inc.severity == "high" and inc.title == title
    incidents._refresh_bad(db, inc, lists())                           # every list forgot both
    assert inc.severity == "high" and inc.title == title


def test_sign_ins_from_listed_addresses_new_reasons_and_failed_mfa_are_kept(db):
    intel.store(db, "feed", [{"source": "feed", "kind": "ip", "value": EXT, "severity": "high", "description": "c2 server"}])
    db.commit()
    first = m365.judge_successes(db, [ok(EXT, "dana@corp.example", minutes=5)], {})
    assert len(first) == 1 and first[0]["level"] == 12 and "basis_listed" in first[0]["rule_groups"]
    assert first[0]["raw"]["facts"]["address_on_threat_list"] is True
    assert lan.store_alerts(db, first) == 1
    # the same account, address and day, now also with a risk detection: its own alert, not a dropped repeat
    again = m365.judge_successes(db, [ok(EXT, "dana@corp.example", riskLevelDuringSignIn="high")], {})
    assert len(again) == 1 and again[0]["external_id"] != first[0]["external_id"]
    assert lan.store_alerts(db, again) == 1
    db.commit()

    # the password was right and MFA failed: kept, and five of them from outside are an attempt on the account
    row = m365.normalise_signin(signin(EXT, "dana@corp.example", code=500121))
    assert row["level"] == 6 and row["raw"]["reason"] == "MFA failed or denied" and "MFA failed" in row["rule_description"]
    fails = [{"src_ip": EXT, "country": "BR", "code": 500121, "reason": "x", "org": False}] * 5
    assert any("MFA failed" in w for w in m365.account_pattern(fails))
    assert m365.account_pattern(fails[:4]) == []
    assert m365.normalise_signin(signin(EXT, "dana@corp.example", code=50076)) is None      # the routine MFA prompt


def test_an_address_is_the_organisations_own_only_after_some_days(db):
    """Five accounts from one address made it "the organisation's own" at once: exactly what one attacker with five
    passwords looks like. After the first week of learning the address must have been in use for some days."""
    now = datetime.now(UTC)
    db.add(M365SigninSeen(account="old@corp.example", ip="2.50.5.121", country="AE", first_seen=now - timedelta(days=30),
                          last_seen=now, successes=9))
    for i in range(5):
        db.add(M365SigninSeen(account=f"u{i}@corp.example", ip="203.0.113.77", country="RU",
                              first_seen=now - timedelta(hours=2), last_seen=now, successes=1))
    db.commit()
    assert "203.0.113.77" not in m365.org_addresses(db, {})
    for r in db.query(M365SigninSeen).filter(M365SigninSeen.ip == "203.0.113.77"):
        r.first_seen = now - timedelta(days=4)
    db.commit()
    assert "203.0.113.77" in m365.org_addresses(db, {})


def test_a_correlation_whose_alerts_are_all_taken_is_written_on_their_incident(db):
    lan.store_alerts(db, [_wazuh("SRV-01", "Suspicious service installed", level=12, groups=("attack",))])
    db.commit()
    inc = _incident(db, "Level 12 alert on SRV-01", "EP-01", rule="high_level", subject="SRV-01")
    inc.severity = "medium"
    db.commit()
    now = datetime.now(UTC)
    f = incidents.Finding(rule="spread", key="spread:w1", title="The same rule on 3 hosts", severity="critical",
                          summary="Suspicious service installed on SRV-01, SRV-02, SRV-03", alerts=db.query(Alert).all())
    assert incidents._apply(db, f, now) == (None, False)
    assert incidents._apply(db, f, now) == (None, False)
    db.commit()
    db.refresh(inc)
    notes = db.query(IncidentNote).filter(IncidentNote.incident_id == inc.id).all()
    assert inc.severity == "critical" and len(notes) == 1 and notes[0].text.startswith("Also matches the correlation rule spread")
    # a rule that already has its own incident on these alerts adds nothing
    same = incidents.Finding(rule="high_level", key="high_level:SRV-01", title="t", severity="high", summary="s", alerts=f.alerts)
    assert incidents._apply(db, same, now) == (None, False)
    assert db.query(IncidentNote).filter(IncidentNote.incident_id == inc.id).count() == 1


def test_remote_commands_from_a_domain_controller_are_lateral_movement(db):
    rows = [ndr("172.16.30.20", "172.16.11.5", "ET INFO Powershell Command With Encoded Argument Over SMB - Likely Lateral Movement", "Lateral_Movement")]
    rows += [ndr("172.16.30.40", f"172.16.11.{n}", "ET INFO SMB2 NT Create AndX Request For a DLL File - Possible Lateral Movement", "Lateral_Movement")
             for n in (6, 7, 8)]
    lan.store_alerts(db, rows)
    db.commit()
    incidents.RESOLVERS.update({"172.16.30.20", "172.16.30.40"})
    try:
        found = list(incidents._lateral(db.query(Alert).all(), datetime.now(UTC)))
    finally:
        incidents.RESOLVERS.clear()
    assert [f.src_ip for f in found] == ["172.16.30.20"]                 # file copies from a controller stay routine
    assert "domain controller" in found[0].summary


def test_an_incident_whose_alerts_were_deleted_by_retention_is_not_closed_as_noise(db):
    inc = _incident(db, "Old and never looked at", "EP-01", link=False)
    inc.alert_count = 3
    db.commit()
    incidents.consolidate(db, None, datetime.now(UTC))
    db.commit()
    db.refresh(inc)
    assert inc.status == "new"


def test_a_failed_incident_pass_shows_on_platform_health(db, monkeypatch):
    assert lan.pass_error({"opened": 1}) is None and lan.pass_error(None) is None
    assert lan.pass_error({"verdict_error": "verdicts: KeyError: 'x'"}) == "verdicts: KeyError: 'x'"

    def boom(*a, **kw):
        raise KeyError("x")

    monkeypatch.setattr(verdict, "refresh", boom)
    lan.store_alerts(db, [_wazuh("SRV-01", "Suspicious service installed", level=13, groups=("attack",))])
    db.commit()
    out = incidents.run(db)
    assert out["opened"] >= 1 and out["verdict_error"].startswith("verdicts: KeyError")
    lan.incidents_after(db, 1)
    assert any("KeyError" in v for v in lan.PASS_ERRORS.values())
    monkeypatch.undo()
    lan.incidents_after(db, 1)
    assert not lan.PASS_ERRORS

    name = [n for n in platform_health.CONNECTORS if n not in ("wazuh", "clear_ndr", "active_directory")][0]
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name=name, last_success=now, last_attempt=now, detail={"correlation_error": "verdicts: KeyError: 'x'"}))
    db.commit()
    up = {"reachable": True, "sealed": False, "detail": "", "progress": 0, "threshold": 3}
    found = [p for p in platform_health.problems(db, now, vault_now=up) if p["key"].startswith("correlation:")]
    assert len(found) == 1 and found[0]["severity"] == "high" and "KeyError" in found[0]["detail"]
    assert "incidents are not being built" in found[0]["title"]


def test_a_critical_incident_in_the_queue_lane_is_on_the_default_view(db, client, login_as):
    crit = _incident(db, "Critical but scored for working hours", "EP-01", link=False)
    crit.severity, crit.lane = "critical", "queue"
    high = _incident(db, "High, for working hours", "EP-02", link=False)
    high.lane = "queue"
    db.commit()
    login_as(["soc_lead"])
    assert [i["id"] for i in client.get("/api/v1/incidents?queue=attention").json()] == [crit.id]
    assert client.get("/api/v1/incidents/queue").json()["attention"] == 1


def test_every_open_incident_gets_its_verdict_in_turn(db, monkeypatch):
    monkeypatch.setattr(verdict, "NEWEST", 2)
    monkeypatch.setattr(verdict, "IN_TURN", 1)
    incs = [_incident(db, f"Incident {n}", "EP-01", link=False) for n in range(4)]
    verdict.refresh(db, force=True)
    assert db.query(Incident).filter(Incident.verdict_at.is_not(None)).count() == 3
    verdict.refresh(db, force=True)
    assert db.query(Incident).filter(Incident.verdict_at.is_not(None)).count() == len(incs)


def test_a_time_slice_too_busy_to_page_through_is_read_in_halves(monkeypatch):
    calls = []

    def fake(c, token, lo, base, hi, max_pages=100):
        calls.append((lo, hi))
        if hi - lo > 4000:
            return [{"_id": "first-10000-only"}], 20000, True
        return [{"_id": f"{lo}-{hi}"}], 1, False

    monkeypatch.setattr(clear_ndr, "read_alerts", fake)
    docs, cut = clear_ndr.read_slice(None, "t", 0, 16000)
    assert not cut and sorted(d["_id"] for d in docs) == ["0-4000", "12000-16000", "4000-8000", "8000-12000"]
    assert len(calls) == 7


def test_a_mistyped_vpn_password_is_a_record_and_each_user_has_their_own_incident(db):
    """Every VPN login after any failure from its address was a critical alert, and all of them, for every user, went
    into one incident under the firewall's name."""
    lan.store_alerts(db, [vpn("203.0.113.7", user="Dana.1", minutes=m) for m in (9, 8)])           # Dana mistypes twice
    lan.store_alerts(db, [vpn("203.0.113.8", user=u, minutes=7) for u in ("Dana.1", "admin")])      # another name is tried
    lan.store_alerts(db, [vpn("203.0.113.9", user="Dana.1", minutes=30 - m) for m in range(6)])     # more than a person mistypes
    db.commit()
    typo, other, many = (fortigate.keep_successes(db, [vpn(ip, action="tunnel-up", user="Dana.1", minutes=1)])[0]
                         for ip in ("203.0.113.7", "203.0.113.8", "203.0.113.9"))
    assert typo["level"] == fortigate.TYPO_LEVEL and "by the same user" in typo["rule_description"]
    assert other["level"] == 12 and many["level"] == 12
    lan.store_alerts(db, [typo, other, many])
    lan.store_alerts(db, fortigate.keep_successes(db, [vpn("203.0.113.8", action="tunnel-up", user="Eli.2", minutes=0)]))
    db.commit()
    incidents.run(db)
    incs = db.query(Incident).filter(Incident.rule == "high_level").all()
    assert sorted((i.subject, i.alert_count) for i in incs) == [("Dana.1", 2), ("Eli.2", 1)]        # the typo opened nothing
    assert db.query(Alert).filter(Alert.rule_id == fortigate.VPN_OK).count() == 4                    # and is still stored
    verdict.refresh(db, force=True)
    assert {i.verdict for i in db.query(Incident).filter(Incident.rule == "high_level")} == {"check"}


def test_an_older_vpn_incident_is_settled_by_a_typo_only_while_no_other_name_was_tried(db):
    lan.store_alerts(db, [vpn("203.0.113.20", user="Fay.3", minutes=5), _vpn_ok("Fay.3", "203.0.113.20", minutes=1)])
    db.commit()
    inc = _incident(db, "VPN logins after failures on ATH-FW-01", "NET-03", rule="high_level", subject="ATH-FW-01")
    ctx = verdict.Context(db, datetime.now(UTC))
    v = verdict.judge(inc, verdict._alerts(db, inc), ctx)
    assert v.verdict == "expected" and "mistyped" in v.reason
    lan.store_alerts(db, [vpn("203.0.113.20", user="root", minutes=3)])
    db.commit()
    assert verdict.judge(inc, verdict._alerts(db, inc), ctx).verdict == "check"


def test_mailbox_changes_make_one_incident_per_account_with_a_verdict_about_the_mailbox(db):
    """Inbox rules of every user went into one incident named after the tenant, titled with an Exchange object path
    and judged as "unusual sign-in activity"."""
    from cybersentinel.connectors import m365_activity as act

    def hide(user, n):
        e = {"Id": f"id-{n}", "CreationTime": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S"), "Operation": "New-InboxRule",
             "UserId": user, "ClientIP": "203.0.113.9", "ObjectId": f"SRV01.PROD.EXAMPLE/Hosted Organizations/corp.example/User {n}\\CV",
             "Parameters": [{"Name": "Name", "Value": "CV"}, {"Name": "DeleteMessage", "Value": "True"}]}
        return act.normalise_exchange(e, {"corp.example"})

    rows = [hide("ann@corp.example", 1), hide("bob@corp.example", 2)]
    assert "SRV01" not in rows[0]["rule_description"] and "ann@corp.example" in rows[0]["rule_description"]
    lan.store_alerts(db, rows)
    db.commit()
    incidents.run(db)
    verdict.refresh(db, force=True)
    incs = db.query(Incident).filter(Incident.code == "ID-05").all()
    assert sorted(i.subject for i in incs) == ["ann@corp.example", "bob@corp.example"]
    assert all(i.verdict == "check" and "mailbox" in i.verdict_reason and not i.handled_auto for i in incs)

DAY = 24 * 60


def _routine(db, address, users, days=(2, 3, 4)):
    """Routine logins (no failure before them) of these users from one address on these days back."""
    rows = fortigate.keep_successes(db, [vpn(address, action="tunnel-up", user=u, minutes=d * DAY + 5) for d in days for u in users])
    assert {r["rule_id"] for r in rows} == {fortigate.VPN_SEEN} and {r["level"] for r in rows} == {fortigate.SEEN_LEVEL}
    lan.store_alerts(db, rows)
    db.commit()
    return rows


def test_a_shared_vpn_address_is_learned_from_routine_logins_and_explains_only_its_own_users(db):
    """A routine VPN login was never stored, so nothing knew who logs in from where: at an office address one person's
    mistyped password made every colleague's login a critical alert."""
    office, home = "203.0.113.40", "203.0.113.41"
    assert len(_routine(db, office, ("Ann.1", "Ben.2", "Cy.3", "Di.4"))) == 12
    _routine(db, home, ("Ann.1",))
    incidents.run(db)
    assert db.query(Incident).count() == 0                                             # records open nothing

    def login(address, user):
        return fortigate.keep_successes(db, [vpn(address, action="tunnel-up", user=user, minutes=1)])[0]

    lan.store_alerts(db, [vpn(office, user="Ben.2", minutes=9), vpn(home, user="Ben.2", minutes=9)])   # Ben mistypes
    db.commit()
    ann = login(office, "Ann.1")
    assert ann["level"] == fortigate.TYPO_LEVEL and "shared address (4 users" in ann["rule_description"]
    assert login(office, "Eve.5")["level"] == fortigate.TYPO_LEVEL                     # a new colleague at the office
    assert login(home, "Ann.1")["level"] == 12                                         # one user: not a shared address
    lan.store_alerts(db, [vpn(office, user="admin", minutes=8)])                       # a name nobody there uses
    db.commit()
    assert login(office, "Ann.1")["level"] == 12 and login(office, "Eve.5")["level"] == 12

    now = datetime.now(UTC)
    known = {"ann.1", "ben.2", "cy.3", "di.4"}

    def failed(*names):
        return [(now - timedelta(minutes=5), n) for n in names]

    assert fortigate.colleagues(failed("Ben.2", "Cy.3"), known, "Eve.5", now) == 2
    assert fortigate.colleagues(failed(*["Ann.1"] * 5), known, "Ann.1", now) == 0      # more than a person mistypes
    assert fortigate.colleagues(failed(*["Ben.2"] * 5), known, "Ann.1", now) == 5      # Ben's failures are Ben's matter
    assert fortigate.colleagues(failed("Ann.1", "Ben.2", "Cy.3", "Di.4"), known, "Ann.1", now) == 0   # too many names: guessing
    assert fortigate.colleagues(failed("Ben.2"), set(), "Ann.1", now) == 0


def test_a_busy_shared_address_is_known_although_every_login_there_follows_a_failure(db):
    """Where somebody mistypes every day, every login followed a failure, became a critical alert in an open incident
    and so never counted as history: the address could not be learned, however long it was watched."""
    office = "203.0.113.70"

    def login(*users, minutes=1):
        return fortigate.keep_successes(db, [vpn(office, action="tunnel-up", user=u, minutes=minutes) for u in users])

    lan.store_alerts(db, [vpn(office, user="Ben.2", minutes=m) for m in (9, 8)])       # Ben mistypes twice
    db.commit()
    assert login("Ann.1", minutes=7)[0]["level"] == 12                                 # Ben has not got in yet
    ben, ann = login("Ben.2", "Ann.1", minutes=6)                                      # read in one pass
    assert ben["level"] == fortigate.TYPO_LEVEL and "by the same user" in ben["rule_description"]
    assert ann["level"] == fortigate.TYPO_LEVEL and "shared address (2 users" in ann["rule_description"]
    lan.store_alerts(db, [ben, ann])
    db.commit()
    assert login("Cy.3", minutes=5)[0]["level"] == fortigate.TYPO_LEVEL                # Ben is a user of the address

    lan.store_alerts(db, [vpn(office, user="Zed.9", minutes=4)])                       # a name that never got in
    db.commit()
    cy = login("Cy.3", minutes=3)[0]
    assert cy["level"] == 12
    lan.store_alerts(db, [cy])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.rule == "high_level").one()
    assert inc.subject == "Cy.3"
    v = verdict.judge(inc, verdict._alerts(db, inc), verdict.Context(db, datetime.now(UTC)))
    assert v.verdict == "check"                                                        # and the verdict says why
    assert "Why it stays open: of 1 login(s) by Cy.3 from 203.0.113.70, 1 followed a failed login with a name that never got in from this address (zed.9)" in v.reason
    assert any(e["text"].startswith("Not explained: of 1 login(s)") for e in v.evidence)
    at = datetime.now(UTC)
    tried = [(at - timedelta(minutes=5), n) for n in ("Ben.2",) * 5 + ("Ann.1", "Cy.3", "Di.4")]
    assert fortigate.mistyping(tried, {"ben.2", "ann.1", "cy.3", "di.4"}, "Ben.2", at) == ("many", {"ben.2": 5})
    assert fortigate.mistyping(tried, {"ben.2", "ann.1", "cy.3", "di.4"}, "Ann.1", at)[0] == "crowd"   # not "many": Ben's count is Ben's
    assert fortigate.mistyping(tried[4:], {"ben.2", "ann.1", "cy.3", "di.4"}, "Ann.1", at)[0] == "crowd"
    assert fortigate.mistyping(tried[4:], {"ben.2", "ann.1"}, "Ann.1", at) == ("stranger", {"cy.3": 1, "di.4": 1})
    assert fortigate.mistyping([], {"ben.2"}, "Ann.1", at) == ("none", {})
    assert fortigate.mistyping(tried[4:6], {"ben.2", "ann.1"}, "Ann.1", at) == ("", {"ben.2": 1, "ann.1": 1})
    assert fortigate.vpn_users(db, office, datetime.now(UTC)) == {"ben.2", "ann.1", "cy.3"}    # also the open login
    assert {u for _, u in fortigate.vpn_logins(db, office, datetime.now(UTC))} == {"Ben.2", "Ann.1"}   # "seen before" still leaves it out
    zed = login("Zed.9", minutes=2)[0]                                                 # Zed gets in after all
    assert zed["level"] == fortigate.TYPO_LEVEL
    lan.store_alerts(db, [zed])
    db.commit()
    v = verdict.judge(inc, verdict._alerts(db, inc), verdict.Context(db, datetime.now(UTC)))
    assert v.verdict == "expected" and "shared address (4 users" in v.reason


def test_an_older_vpn_incident_is_settled_by_a_shared_address_only_while_its_own_users_failed(db):
    office = "203.0.113.60"
    _routine(db, office, ("Ann.1", "Ben.2", "Cy.3"))
    lan.store_alerts(db, [vpn(office, user="Ben.2", minutes=5), _vpn_ok("Gus.7", office, minutes=1)])
    db.commit()
    inc = _incident(db, "VPN login after failures", "NET-03", rule="high_level", subject="Gus.7", link=False)
    ok_alert = db.query(Alert).filter(Alert.rule_id == fortigate.VPN_OK).one()
    db.add(IncidentAlert(incident_id=inc.id, alert_id=ok_alert.id))
    inc.alert_count = 1
    db.commit()
    ctx = verdict.Context(db, datetime.now(UTC))
    assert ctx.vpn_history({"Ann.1", "Gus.7"}, office, datetime.now(UTC) - timedelta(hours=24)) == ["Ann.1"]   # routine logins are history
    v = verdict.judge(inc, verdict._alerts(db, inc), ctx)
    assert v.verdict == "expected" and "shared address (4 users" in v.reason
    lan.store_alerts(db, [vpn(office, user="root", minutes=3)])
    db.commit()
    assert verdict.judge(inc, verdict._alerts(db, inc), ctx).verdict == "check"

def test_a_failed_name_is_compared_without_spaces_and_in_its_email_form(db):
    """The firewall logs a failed name as typed. A name pasted with a space, or the e-mail address in place of the
    login name, read as a stranger's name and kept the user's own login open as a critical alert."""
    at = datetime.now(UTC)

    def failed(*names):
        return [(at - timedelta(minutes=5), n) for n in names]

    assert fortigate.own_typos(failed(" Ann.1", "ann.1 ", "Ann.1@corp.example"), "Ann.1", at) == 3
    assert fortigate.own_typos(failed(*[" Ann.1"] * 5), "Ann.1", at) == 0               # the limit counts every form
    assert fortigate.own_typos(failed("Ann.1@corp.example", "Ben.2"), "Ann.1", at) == 0
    known = {"ann.1", "ben.2"}
    assert fortigate.mistyping(failed(" Ben.2", "ben.2@corp.example"), known, "Ann.1", at) == ("", {"ben.2": 2})
    assert fortigate.mistyping(failed("Ann.1 ", "ann.1@corp.example", *["Ann.1"] * 3), known, "Ann.1", at) == ("many", {"ann.1": 5})
    assert fortigate.mistyping(failed("zed.9@corp.example", " root"), known, "Ann.1", at) == ("stranger", {"zed.9@corp.example": 1, "root": 1})
    assert fortigate.same_name("Ann.1@corp.example", {"ann.1@corp.example", "ann.1"}) == "ann.1@corp.example"   # a login name of its own

    office = "203.0.113.90"
    _routine(db, office, ("Ann.1", "Ben.2"))
    lan.store_alerts(db, [vpn(office, user=" Ann.1", minutes=9), vpn(office, user="Ben.2 ", minutes=8)])
    db.commit()
    ann = fortigate.keep_successes(db, [vpn(office, action="tunnel-up", user="Ann.1", minutes=1)])[0]
    assert ann["level"] == fortigate.TYPO_LEVEL and "shared address (2 users" in ann["rule_description"]


def test_a_colleagues_repeated_failures_are_raised_once_under_the_colleague(db):
    """One user's device kept trying an old password from the office address: every colleague who logged in that day
    got a critical alert for it, and nothing named the user whose logins failed."""
    office = "203.0.113.91"
    _routine(db, office, ("Ann.1", "Ben.2", "Cy.3"))
    lan.store_alerts(db, [vpn(office, user="Ben.2", minutes=m) for m in range(30, 24, -1)])     # Ben fails six times
    db.commit()
    cy = fortigate.keep_successes(db, [vpn(office, action="tunnel-up", user="Cy.3", minutes=10)])[0]
    assert cy["level"] == fortigate.TYPO_LEVEL                                         # Ben's failures do not
    lan.store_alerts(db, [cy])
    db.commit()
    incidents.run(db)
    inc = db.query(Incident).one()
    assert (inc.rule, inc.code, inc.subject, inc.src_ip, inc.alert_count, inc.severity) == ("vpn_repeat", "NET-03", "Ben.2", office, 6, "medium")
    verdict.refresh(db, force=True)
    db.refresh(inc)
    assert inc.verdict == "check" and not inc.handled_auto and "Ben.2" in inc.verdict_reason
    incidents.run(db)
    assert db.query(Incident).count() == 1                                             # raised once

    inc.status = "resolved"                                                            # answered: four more open nothing
    lan.store_alerts(db, [vpn(office, user="Ben.2", minutes=m) for m in (9, 8, 7, 6)])
    db.commit()
    incidents.run(db)
    assert db.query(Incident).count() == 1
    lan.store_alerts(db, [vpn(office, user="Ben.2", minutes=5)])                        # the fifth does
    db.commit()
    incidents.run(db)
    assert db.query(Incident).filter(Incident.status == "new", Incident.rule == "vpn_repeat").one().alert_count == 5

    lan.store_alerts(db, [_vpn_ok("Ben.2", office, minutes=4)] + [vpn(office, user="Ben.2", minutes=m) for m in (3, 2)])
    db.commit()
    assert [f for f in incidents._vpn_repeats(db, datetime.now(UTC))] == []             # Ben got in: counted from there


def test_an_incident_that_holds_every_users_logins_is_filed_again_per_user(db):
    """An incident from before there was one per user kept every user's VPN logins under the gateway's name: one
    login nobody could explain kept all of them open, and no rule about a user at an address could settle the rest."""
    lan.store_alerts(db, [_vpn_ok("Ann.1", "203.0.113.80", minutes=3 * DAY), _vpn_ok("Ann.1", "203.0.113.80", minutes=2 * DAY),
                          _vpn_ok("Ben.2", "203.0.113.81", minutes=2 * DAY)])
    db.commit()
    old = _incident(db, "VPN logins after failures on ATH-FW-01", "NET-03", rule="high_level", subject="ATH-FW-01")
    assert old.alert_count == 3
    out = incidents.run(db)
    assert out["refiled_per_user"] == 2
    db.refresh(old)
    assert old.status == "false_positive" and old.alert_count == 0 and "one incident per user" in old.resolution
    incs = db.query(Incident).filter(Incident.status == "new", Incident.rule == "high_level").all()
    assert sorted((i.subject, i.alert_count) for i in incs) == [("Ann.1", 2), ("Ben.2", 1)]
    assert all(":user:" in i.dedup_key and i.verdict for i in incs)                    # and each has its own verdict
    assert db.query(IncidentAlert).count() == 3                                        # no alert lost on the way
    assert "refiled_per_user" not in incidents.run(db)                                 # done once

    lan.store_alerts(db, [_vpn_ok("Cy.3", "203.0.113.82", minutes=2 * DAY)])
    db.commit()
    mine = _incident(db, "VPN logins a person works on", "NET-03", rule="high_level", subject="ATH-FW-01", link=False)
    db.add(IncidentAlert(incident_id=mine.id, alert_id=db.query(Alert).filter(Alert.src_ip == "203.0.113.82").one().id))
    mine.alert_count, mine.assignee = 1, "analyst"
    db.commit()
    assert "refiled_per_user" not in incidents.run(db)                                 # in a person's hands: left alone
    db.refresh(mine)
    assert mine.status == "new" and mine.alert_count == 1
