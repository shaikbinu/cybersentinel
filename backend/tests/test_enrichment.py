"""Enrichment of the evidence pack: reputation, the computers involved, how common the alerts are, backups; that a
part that fails does not stop the others; and that one customer's computers are not described with another's."""

from datetime import timedelta

from sqlalchemy import select

from cybersentinel import enrichment, evidence
from cybersentinel.connectors import wazuh
from cybersentinel.db import scope_of, set_scope
from cybersentinel.models import Alert, Endpoint, Incident, Indicator, Kev, Lookup, Vulnerability

from .conftest import first_customer, make_customer
from .test_backup import _hit as veeam_hit
from .test_evidence import NOW, _alert, _case, _incident

HASH = "ab" * 32


def _part(pack, key):
    return next(p for p in pack["enrichment"] if p["key"] == key)


def _by_subject(part):
    return {i["subject"]: i for i in part["items"]}


def _looked_up(db, provider, kind, value, verdict):
    db.add(Lookup(provider=provider, kind=kind, value=value, status="ok", verdict=verdict, requested_by="system",
                  requested_at=NOW, done_at=NOW, details={}))


def test_reputation_from_known_bad_lists_and_lookup_results(db):
    listed, clean, quiet = _alert(db, 20, "Connection"), _alert(db, 19, "Connection"), _alert(db, 18, "Connection")
    listed.src_ip, clean.src_ip, quiet.src_ip = "203.0.113.7", "198.51.100.9", "198.51.100.200"
    internal = _alert(db, 17, "Connection")
    internal.src_ip = "10.1.2.3"
    changed = _alert(db, 16, "File changed", raw={"syscheck": {"sha256_after": HASH}})
    inc = _incident(db, [listed, clean, quiet, internal, changed])
    db.add(Indicator(source="feodo", kind="ip", value="203.0.113.7", description="Emotet C2", severity="high",
                     first_seen=NOW, last_seen=NOW))
    _looked_up(db, "virustotal", "ip", "198.51.100.9", "clean")
    _looked_up(db, "otx", "ip", "198.51.100.9", "clean")
    _looked_up(db, "virustotal", "sha256", HASH, "malicious")
    db.commit()
    pack = evidence.pack(db, inc, NOW)
    assert [p["key"] for p in pack["enrichment"]] == ["reputation", "device", "prevalence", "backup"]
    part = _part(pack, "reputation")
    assert part["status"] == "collected" and "No reputation service is switched on" in part["note"]
    by = _by_subject(part)
    assert set(by) == {"203.0.113.7", "198.51.100.9", "198.51.100.200", HASH}      # the internal address is left out
    assert by["203.0.113.7"]["weight"] == "for" and "abuse.ch Feodo Tracker (Emotet C2)" in by["203.0.113.7"]["text"]
    assert by["198.51.100.9"]["weight"] == "against" and "(2 asked)" in by["198.51.100.9"]["text"]
    assert by["198.51.100.200"]["weight"] == "neutral" and "on no known-bad list" in by["198.51.100.200"]["text"]
    assert by[HASH]["weight"] == "for" and "malicious per virustotal (1 of 1 services)" in by[HASH]["text"]
    assert by[HASH]["ref"] == f"sha256:{HASH}"

    cloud = _incident(db, [_alert(db, 5, "Sign-in", source="m365", agent=None, agent_id=None)])
    part = _part(evidence.pack(db, cloud, NOW), "reputation")
    assert part["status"] == "nothing" and part["items"] == []


def test_the_computers_agents_and_open_vulnerabilities(db):
    db.add(Endpoint(source="wazuh", external_id="012", name="PC-84.corp.example", ip="10.1.2.84", os="Windows 11",
                    status="active", last_seen=NOW, updated_at=NOW))
    db.add(Endpoint(source="sentinelone", external_id="s1-84", name="pc-84", status="disconnected",
                    details={"mode": "protect"}, updated_at=NOW))
    for cve, severity in (("CVE-2026-0001", "critical"), ("CVE-2026-0002", "high"), ("CVE-2026-0003", "high")):
        db.add(Vulnerability(source="wazuh", agent_id="012", host="PC-84", cve=cve, severity=severity, package="x",
                             updated_at=NOW))
    db.add(Vulnerability(source="wazuh", agent_id="050", host="OTHER", cve="CVE-2026-0001", severity="critical",
                         package="x", updated_at=NOW))
    db.add(Kev(cve="CVE-2026-0001", ransomware=True))
    inc = _incident(db, [_alert(db, 20, "Suspicious program"), _alert(db, 19, "Suspicious program", agent="PC-99")])
    part = _part(evidence.pack(db, inc, NOW), "device")
    assert part["status"] == "collected"
    texts = [(i["subject"], i["text"], i["weight"]) for i in part["items"]]
    assert ("PC-84", "SentinelOne agent disconnected, mode protect, last seen never. The agent is not connected: "
            "what happened on this computer since is not recorded", "neutral") in texts
    wazuh_agent = next(t for s, t, _ in texts if s == "PC-84" and t.startswith("Wazuh agent active"))
    assert "Windows 11" in wazuh_agent and "address 10.1.2.84" in wazuh_agent and "not connected" not in wazuh_agent
    vulns = next(i for i in part["items"] if i["ref"] == "vulnerabilities:pc-84")
    assert vulns["weight"] == "for" and vulns["text"] == ("Open vulnerabilities: 1 critical, 2 high. Exploited in the "
                                                          "wild (CISA KEV): 1 (CVE-2026-0001); 1 used by ransomware")
    missing = next(i for i in part["items"] if i["subject"] == "PC-99")
    assert missing["text"].startswith("No Wazuh or SentinelOne agent is known under this name")

    cloud = _incident(db, [_alert(db, 5, "Sign-in", source="m365", agent=None, agent_id=None)])
    assert _part(evidence.pack(db, cloud, NOW), "device")["status"] == "nothing"


def test_a_firewall_alert_gets_its_site_its_destination_and_the_computer_behind_the_address(db):
    """A firewall names an internal address and where it went, not a computer: the site and the destination are
    checked for reputation, and the computer is found from the agents' records."""
    db.add(Endpoint(source="sentinelone", external_id="s1-4", name="WS04", ip="172.16.50.203", status="connected",
                    last_seen=NOW, updated_at=NOW))
    visit = _alert(db, 20, "Allowed visit to a malicious site", source="fortigate", agent="FW-01", agent_id=None,
                   raw={"srcip": "172.16.50.203", "dstip": "203.0.113.80", "url": "https://www.example.org/a?b=1"})
    visit.src_ip = "172.16.50.203"
    inc = _incident(db, [visit], src_ip="172.16.50.203")
    pack = evidence.pack(db, inc, NOW)
    assert set(_by_subject(_part(pack, "reputation"))) == {"203.0.113.80", "www.example.org"}
    device = _part(pack, "device")
    assert device["status"] == "collected" and {i["subject"] for i in device["items"]} == {"WS04"}
    refs = [i["ref"] for i in device["items"]]
    assert refs == ["address:172.16.50.203", "sentinelone:s1-4"]
    assert "172.16.50.203" in device["items"][0]["text"]

    unknown = _alert(db, 10, "Allowed visit to a malicious site", source="fortigate", agent="FW-01", agent_id=None)
    unknown.src_ip = "172.16.50.77"                                         # no agent reports from this address
    assert _part(evidence.pack(db, _incident(db, [unknown]), NOW), "device")["status"] == "nothing"


def test_how_common_the_alerts_are(db):
    new = _alert(db, 20, "A rule never seen here")
    common = _alert(db, 19, "Logon failure")
    common.rule_id = "60122"
    for n in range(6):
        earlier = _alert(db, 60 * 24 * 3 + n, "Logon failure", agent=f"PC-{n}")
        earlier.rule_id = "60122"
    rare = _alert(db, 18, "Service installed")
    rare.rule_id = "61138"
    before = _alert(db, 60 * 24 * 2, "Service installed")
    before.rule_id = "61138"
    long_ago = _alert(db, 60 * 24 * 45, "Service installed")
    long_ago.rule_id = "61138"
    inc = _incident(db, [new, common, rare])
    part = _part(evidence.pack(db, inc, NOW), "prevalence")
    by = {i["ref"]: i for i in part["items"]}
    first = by[f"rule:wazuh:{new.rule_id}"]
    assert first["weight"] == "for" and first["text"] == ("1 alert(s) on 1 computer(s) in 30 days; not seen in the "
                                                          "30 days before this incident")
    assert first["subject"] == f"A rule never seen here (wazuh rule {new.rule_id})"
    assert by["rule:wazuh:60122"]["weight"] == "against"
    assert by["rule:wazuh:60122"]["text"].startswith("7 alert(s) on 7 computer(s) in 30 days; seen 6 time(s) before")
    assert by["rule:wazuh:61138"]["weight"] == "neutral"                    # seen before, on one computer only
    assert by["rule:wazuh:61138"]["text"] == ("2 alert(s) on 1 computer(s) in 30 days; seen 1 time(s) before this "
                                              "incident")


def test_backups_of_the_computers_and_deletions_near_the_incident(db):
    inc = _incident(db, [_alert(db, 30, "Ransom note written", agent="fs01.corp.example"),
                         _alert(db, 29, "Ransom note written", agent="PC-84")])
    part = _part(evidence.pack(db, inc, NOW), "backup")
    assert part["status"] == "not_connected" and part["items"] == []

    rows = [("task_fail", 120), ("task_ok", 60), ("point_deleted", 180), ("mfa_off", 60 * 24 * 3), ("retention", 100)]
    db.add_all([Alert(**wazuh.normalise(veeam_hit(900 + i, key, NOW - timedelta(minutes=m))))
                for i, (key, m) in enumerate(rows)])
    db.commit()
    part = _part(evidence.pack(db, inc, NOW), "backup")
    assert part["status"] == "collected"
    by = _by_subject(part)
    assert by["fs01.corp.example"]["text"].startswith("Last backup failed at ")
    assert by["fs01.corp.example"]["text"].endswith("last successful backup never")
    assert by["PC-84"]["text"] == "No backup result under this name in 7 days."
    tamper = by["Backup server"]
    assert tamper["weight"] == "for" and tamper["text"].startswith("1 deletion(s) or protection change(s)")
    assert "restore point deleted (1)" in tamper["text"] and "CORP\\tempadmin" in tamper["text"]   # not the old one


def test_a_part_that_fails_says_so_and_the_others_are_still_read(db, monkeypatch):
    inc = _case(db)

    def broken(d, names, addresses=None):
        raise ValueError("unexpected record")

    monkeypatch.setattr(enrichment, "device", broken)
    pack = evidence.pack(db, inc, NOW)
    assert _part(pack, "device")["status"] == "failed" and "unexpected record" in _part(pack, "device")["note"]
    assert _part(pack, "prevalence")["status"] == "collected" and pack["facts"]


def test_a_platform_session_reads_as_the_incidents_customer(db):
    a, b = first_customer(db), make_customer(db)
    set_scope(db, b)
    db.add(Endpoint(source="wazuh", external_id="777", name="PC-84", status="active", updated_at=NOW))
    theirs = _case(db).id
    set_scope(db, a)
    db.add(Endpoint(source="wazuh", external_id="012", name="PC-84", status="disconnected", updated_at=NOW))
    db.commit()
    set_scope(db, None)
    inc = db.execute(select(Incident).where(Incident.id == theirs)).scalar_one()
    part = _part(evidence.pack(db, inc, NOW), "device")
    assert [i["ref"] for i in part["items"]] == ["wazuh:777"]               # not the other client's PC-84
    assert scope_of(db) is None                                             # and the session is as it was
    assert len(db.execute(select(Endpoint)).scalars().all()) == 2


def test_the_pack_endpoint_carries_the_enrichment(client, login_as, db):
    inc = _case(db)
    login_as(["customer_viewer"])
    body = client.get(f"/api/v1/incidents/{inc.id}/evidence").json()
    assert [p["key"] for p in body["enrichment"]] == ["reputation", "device", "prevalence", "backup"]
    assert all(p["status"] in ("collected", "nothing", "not_connected") for p in body["enrichment"])
