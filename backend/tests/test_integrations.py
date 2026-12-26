# ruff: noqa: E501
"""Integrations page: switches, credentials into OpenBao (never returned), settings, connection tests."""

from datetime import UTC, datetime

import pytest

from cybersentinel import egress, feeds, integrations, providers, sources, vault
from cybersentinel.connectors import wazuh
from cybersentinel.models import (
    Alert,
    AuditLog,
    EgressHost,
    FeedStatus,
    Incident,
    IncidentAlert,
    IncidentNote,
    Indicator,
    Integration,
    Lookup,
)
from cybersentinel.routers import integrations as router

H = {"X-CS-Request": "1"}


@pytest.fixture
def kv(monkeypatch):
    store: dict = {}

    def write(path, values, merge=True):
        store.setdefault(path, {}).update(values)
        return sorted(store[path])
    monkeypatch.setattr(router, "write_kv", write)
    return store


def test_catalogue_and_permissions(client, login_as):
    login_as(["soc_analyst"])
    assert client.get("/api/v1/integrations").status_code == 403
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["platform_admin"])
    page = client.get("/api/v1/integrations").json()
    cards = {c["name"]: c for c in page["integrations"]}
    assert cards["wazuh"]["available"] and cards["wazuh"]["enabled"] and not cards["wazuh"]["removable"]
    templates = {t["name"]: t for t in page["templates"]}
    assert templates["virustotal"]["hosts"] == ["www.virustotal.com"] and templates["virustotal"]["available"]
    assert not templates["syslog"]["available"] and "wazuh" not in templates and "fortigate" not in templates
    assert client.post("/api/v1/integrations", headers=H, json={"template": "syslog"}).status_code == 409
    assert client.put("/api/v1/integrations/syslog/enabled", headers=H, json={"enabled": True}).status_code == 409


def test_switch_off_stops_collection_and_is_audited(client, login_as, db):
    login_as(["platform_admin"])
    r = client.put("/api/v1/integrations/wazuh/enabled", headers=H, json={"enabled": False})
    assert r.status_code == 200 and r.json()["enabled"] is False
    assert db.query(AuditLog).filter(AuditLog.action == "integration.disable", AuditLog.object_id == "wazuh").count() == 1
    db.expire_all()
    assert integrations.enabled(db, "wazuh") is False
    state: dict = {"creds": None}
    assert wazuh._control(state) is False and wazuh.healthy() is True   # off on purpose is healthy


def test_credentials_go_to_openbao_never_back(client, login_as, db, kv):
    login_as(["platform_admin"])
    r = client.put("/api/v1/integrations/wazuh/credentials", headers=H,
                   json={"values": {"indexer_user": "cs_ro", "indexer_password": "S3cret!x", "api_user": "", "api_password": ""}})
    assert r.status_code == 200, r.text
    assert kv["connectors/wazuh"] == {"indexer_user": "cs_ro", "indexer_password": "S3cret!x"}   # blanks keep old values
    body = r.text
    assert "S3cret" not in body and r.json()["secrets_set"] == ["indexer_password", "indexer_user"]
    log = db.query(AuditLog).filter(AuditLog.action == "integration.credentials").one()
    assert log.details == {"fields": ["indexer_password", "indexer_user"]} and "S3cret" not in str(log.details)
    assert r.json()["test_requested_at"]                                       # saving requests a test
    assert client.put("/api/v1/integrations/wazuh/credentials", headers=H,
                      json={"values": {"indexer_user": "x\ny"}}).status_code == 400


def test_settings_change_the_connector(client, login_as, db):
    login_as(["platform_admin"])
    assert client.put("/api/v1/integrations/wazuh/settings", headers=H, json={"values": {"min_level": 2}}).status_code == 400
    assert client.put("/api/v1/integrations/wazuh/settings", headers=H, json={"values": {"indexer_password": "x"}}).status_code == 400
    r = client.put("/api/v1/integrations/wazuh/settings", headers=H, json={"values": {"min_level": 9}})
    assert r.status_code == 200 and r.json()["settings"]["min_level"] == 9
    db.expire_all()
    assert wazuh.min_level(db) == 9


def test_connection_test_and_certificate_trust(client, login_as, db, kv, monkeypatch):
    login_as(["platform_admin"])
    client.post("/api/v1/integrations/wazuh/test", headers=H)
    fp = {"indexer_fingerprint": "a" * 64, "api_fingerprint": "b" * 64}
    monkeypatch.setattr(wazuh, "connection_test", lambda: (False, "The indexer certificate differs", {"presented": fp, "pinned_match": False}))
    assert wazuh._control({}) is True
    card = next(c for c in client.get("/api/v1/integrations").json()["integrations"] if c["name"] == "wazuh")
    assert card["test_result"]["ok"] is False and card["test_result"]["presented"] == fp
    db.expire_all()
    assert integrations.take_test(db, "wazuh") is None                          # answered once
    r = client.post("/api/v1/integrations/wazuh/trust-certificates", headers=H)
    assert r.status_code == 200 and kv["connectors/wazuh"] == fp
    assert db.query(AuditLog).filter(AuditLog.action == "integration.trust_certificates").count() == 1


def test_feed_switches_and_tests(db, monkeypatch):
    ran: list[str] = []
    monkeypatch.setattr(feeds, "_jobs", lambda: [(s, lambda s=s: ran.append(s) or [], lambda db, src, items: 1)
                                                 for s in ("cisa_kev", "nvd", "feodo", "spamhaus_drop")])
    integrations.row(db, "public_feeds").enabled = False
    db.commit()
    feeds.run_once()
    assert ran == ["feodo", "spamhaus_drop"]
    r = integrations.row(db, "misp")
    r.test_requested_at = datetime.now(UTC)
    db.commit()
    feeds.answer_tests()
    db.expire_all()
    assert db.get(Integration, "misp").test_result["ok"] is False   # MISP not set up here


def test_wazuh_credentials_set_at_deployment(db):
    integrations.note_stored_fields(db, "wazuh", ["indexer_user", "indexer_password"])
    r = db.get(Integration, "wazuh")
    assert r.secret_fields == ["indexer_password", "indexer_user"] and r.secret_updated_by == "deployment"
    integrations.note_stored_fields(db, "wazuh", ["api_user"])        # never overwrites what the page set
    assert db.get(Integration, "wazuh").secret_fields == ["indexer_password", "indexer_user"]


def test_add_edit_and_remove_from_a_template(client, login_as, db, kv, monkeypatch):
    removed: list[str] = []
    monkeypatch.setattr(router, "delete_kv", removed.append)
    login_as(["platform_admin"])
    assert client.post("/api/v1/integrations", headers=H, json={"template": "virustotal"}).status_code == 400  # key
    r = client.post("/api/v1/integrations", headers=H,
                    json={"template": "virustotal", "credentials": {"api_key": "vt-Secret-1"}, "values": {"per_day": 400}})
    assert r.status_code == 201, r.text
    card = r.json()
    assert card["name"] == "virustotal" and card["removable"] and card["secrets_set"] == ["api_key"]
    assert "vt-Secret" not in r.text and kv["connectors/virustotal"] == {"api_key": "vt-Secret-1"}
    assert card["egress"] == [{"host": "www.virustotal.com", "status": "approved"}]   # approved with the save
    assert card["settings"]["per_day"] == 400 and card["settings"]["per_minute"] == 4 and card["settings"]["lookups"] == 1
    assert client.post("/api/v1/integrations", headers=H,
                       json={"template": "virustotal", "credentials": {"api_key": "x"}}).status_code == 409
    log = db.query(AuditLog).filter(AuditLog.action == "integration.add").one()
    assert "vt-Secret" not in str(log.details) and log.details["hosts"] == ["www.virustotal.com"]
    ok = db.query(AuditLog).filter(AuditLog.action == "egress.approved").one()
    assert ok.object_id == "www.virustotal.com" and ok.details["with"] == "the integration was saved"
    # edit: name and limits
    r = client.put("/api/v1/integrations/virustotal/settings", headers=H, json={"values": {"label": "VT premium", "per_minute": 500}})
    assert r.status_code == 200 and r.json()["label"] == "VT premium" and r.json()["settings"]["per_minute"] == 500
    assert client.put("/api/v1/integrations/wazuh/settings", headers=H, json={"values": {"label": "x"}}).status_code == 400
    # built-in feeds are editable too
    r = client.put("/api/v1/integrations/indicator_feeds/settings", headers=H, json={"values": {"interval_minutes": 120}})
    assert r.status_code == 200 and r.json()["settings"]["interval_minutes"] == 120
    assert client.delete("/api/v1/integrations/wazuh", headers=H).status_code == 409
    db.add(Indicator(source="virustotal", kind="ip", value="203.0.113.9", description="x", severity="high",
                     first_seen=datetime.now(UTC), last_seen=datetime.now(UTC)))
    db.commit()
    assert client.delete("/api/v1/integrations/virustotal", headers=H).status_code == 200
    assert removed == ["connectors/virustotal"] and db.query(Indicator).filter(Indicator.source == "virustotal").count() == 0
    assert db.query(AuditLog).filter(AuditLog.action == "integration.remove").count() == 1


def test_feed_url_is_checked_and_its_host_can_be_revoked(client, login_as, db, monkeypatch, capsys):
    login_as(["platform_admin"])
    for bad in ("http://lists.example.org/bad.txt", "https://198.51.100.7/list.txt", "https://u:p@lists.example.org/x",
                "https://lists.example.org:8443/x"):
        assert client.post("/api/v1/integrations", headers=H, json={"template": "feed", "values": {"url": bad}}).status_code == 400
    r = client.post("/api/v1/integrations", headers=H, json={"template": "feed", "label": "Partner list",
                                                               "values": {"url": "https://lists.example.org/bad.txt"}})
    assert r.status_code == 201 and r.json()["name"] == "feed-1" and r.json()["label"] == "Partner list"
    assert client.post("/api/v1/integrations", headers=H,
                       json={"template": "feed", "values": {"url": "https://lists.example.org/two.txt"}}).json()["name"] == "feed-2"
    monkeypatch.setattr(providers, "feed_fetch", lambda creds, st: b"# list\n203.0.113.5\n10.1.2.3\nevil.example.com\n" + b"a" * 64 + b"\n")
    assert db.get(EgressHost, "lists.example.org").status == "approved"    # the administrator entered it: no second step
    assert egress.main(["decide", "lists.example.org", "rejected", "root"]) == 0
    db.expire_all()
    assert sources.run_feed(db, "feed-1") is False                        # revoked: nothing is fetched
    assert "was refused" in db.get(FeedStatus, "feed-1").last_error
    r = client.put("/api/v1/integrations/feed-1/settings", headers=H, json={"values": {"url": "https://lists.example.org/b.txt"}})
    assert r.status_code == 200 and r.json()["egress"] == [{"host": "lists.example.org", "status": "rejected"}]   # saving does not undo it
    assert egress.main(["decide", "lists.example.org", "approved", "root"]) == 0
    capsys.readouterr()
    egress.main(["approved"])
    assert capsys.readouterr().out == "lists.example.org\n"
    db.expire_all()
    assert sources.run_feed(db, "feed-1") is True
    got = {(i.kind, i.value) for i in db.query(Indicator).filter(Indicator.source == "feed-1")}
    assert got == {("ip", "203.0.113.5"), ("domain", "evil.example.com"), ("sha256", "a" * 64)}   # internal 10.x dropped
    assert db.query(AuditLog).filter(AuditLog.action == "egress.approved").count() == 2           # the save, then the server


def _alert_incident(db, ip):
    now = datetime.now(UTC)
    a = Alert(source="wazuh", external_id=f"x/{ip}", ts=now, severity="high", level=12, rule_id="1", rule_description="r",
              rule_groups=[], mitre_ids=[], mitre_tactics=[], agent_name="web01", src_ip=ip,
              raw={"syscheck": {"sha256_after": "b" * 64}, "full_log": "secret log line"})
    inc = Incident(title="t", severity="high", status="new", rule="high_level", dedup_key=f"k{ip}", summary="",
                   src_ip=ip, mitre_ids=[], alert_count=1, first_seen=now, last_seen=now)
    db.add_all([a, inc])
    db.flush()
    db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
    db.commit()
    return inc


def test_lookups_send_only_the_indicator_within_limits(client, login_as, db, kv, monkeypatch):
    login_as(["platform_admin"])
    client.post("/api/v1/integrations", headers=H, json={"template": "virustotal", "credentials": {"api_key": "k"},
                                                         "values": {"per_minute": 1, "auto_lookup": 1}})
    egress.main(["decide", "www.virustotal.com", "approved", "root"])
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["soc_analyst"])
    inc = _alert_incident(db, "203.0.113.50")
    assert client.post("/api/v1/intel/lookups", headers=H, json={"value": "10.0.0.5"}).status_code == 400
    assert client.post("/api/v1/intel/lookups", headers=H, json={"value": "fileserver.local"}).status_code == 400
    obs = client.get(f"/api/v1/intel/lookups/incident/{inc.id}").json()
    assert {(i["kind"], i["value"]) for i in obs["indicators"]} == {("ip", "203.0.113.50"), ("sha256", "b" * 64)}
    assert obs["services"][0]["label"] == "VirusTotal"
    r = client.post("/api/v1/intel/lookups", headers=H, json={"value": "203.0.113.50", "incident_id": inc.id})
    assert r.status_code == 202 and r.json()["results"][0]["status"] == "pending"
    client.post("/api/v1/intel/lookups", headers=H, json={"value": "b" * 64})
    sent: list[tuple] = []

    def fake(creds, kind, value):
        sent.append((kind, value))
        return {"verdict": "malicious", "summary": "5 of 90 vendors", "link": "https://www.virustotal.com/gui/x"}
    monkeypatch.setitem(providers.LOOKUP, "virustotal", fake)
    monkeypatch.setattr(vault, "read_kv", lambda path: kv[path])
    db.expire_all()
    assert sources.process_lookups(db) == 1                              # 1 per minute: the second one waits
    assert sent == [("ip", "203.0.113.50")]
    res = client.get("/api/v1/intel/lookups", params={"value": "203.0.113.50"}).json()["results"][0]
    assert res["verdict"] == "malicious" and res["status"] == "ok" and res["provider_label"] == "VirusTotal"
    # cached for 24 hours: asking again queues nothing
    client.post("/api/v1/intel/lookups", headers=H, json={"value": "203.0.113.50"})
    assert db.query(Lookup).filter(Lookup.value == "203.0.113.50").count() == 1
    logs = db.query(AuditLog).filter(AuditLog.action == "intel.lookup").all()
    assert len(logs) == 2 and "secret log line" not in str([x.details for x in logs])
    # automatic lookups use the same queue and limits
    db.query(Lookup).delete()
    db.commit()
    assert sources.auto_lookups(db) == 2         # the new incident's address, then (it is high) its file hash
    assert {x.value for x in db.query(Lookup).filter(Lookup.trigger == "auto")} == {"203.0.113.50", "b" * 64}


def test_lookup_classify():
    from cybersentinel import lookups
    assert lookups.classify(" 8.8.8.8 ") == ("ip", "8.8.8.8")
    assert lookups.classify("Evil.Example.COM.") == ("domain", "evil.example.com")
    assert lookups.classify("D41D8CD98F00B204E9800998ECF8427E") == ("md5", "d41d8cd98f00b204e9800998ecf8427e")
    for bad in ("192.168.1.1", "fe80::1", "dc01", "host.corp", "x" * 300, "not an indicator"):
        with pytest.raises(lookups.NotAllowed):
            lookups.classify(bad)


def test_reputation_note_and_severity_raise(client, login_as, db, kv, monkeypatch):
    login_as(["platform_admin"])
    for t in ("virustotal", "abuseipdb"):
        client.post("/api/v1/integrations", headers=H, json={"template": t, "credentials": {"api_key": "k"}})
    egress.main(["decide", "www.virustotal.com", "approved", "root"])
    egress.main(["decide", "api.abuseipdb.com", "approved", "root"])
    monkeypatch.setattr(vault, "read_kv", lambda path: kv[path])
    monkeypatch.setitem(providers.LOOKUP, "virustotal", lambda c, k, v: {"verdict": "malicious", "summary": "x"})
    monkeypatch.setitem(providers.LOOKUP, "abuseipdb", lambda c, k, v: {"verdict": "malicious", "summary": "y"})
    inc = _alert_incident(db, "203.0.113.60")
    inc.severity = "medium"
    db.commit()
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["soc_analyst"])
    client.post("/api/v1/intel/lookups", headers=H, json={"value": "203.0.113.60", "incident_id": inc.id})
    db.expire_all()
    sources.process_lookups(db)
    db.expire_all()
    assert db.get(Incident, inc.id).severity == "high" and db.get(Incident, inc.id).status == "new"
    notes = [n.text for n in db.query(IncidentNote).filter(IncidentNote.incident_id == inc.id)]
    assert any("malicious per AbuseIPDB, VirusTotal (2 of 2 sources)" in n for n in notes)
    assert any("Severity raised from medium to high" in n for n in notes)
    rep = client.get(f"/api/v1/intel/lookups/incident/{inc.id}").json()["indicators"][0]["reputation"]
    assert rep["verdict"] == "malicious" and rep["sources"] == 2
    assert db.query(AuditLog).filter(AuditLog.action == "incident.severity_raised").count() == 1


def _next_code(db, user):
    import time

    import pyotp

    from cybersentinel.security import decrypt_totp_secret
    db.refresh(user)
    return pyotp.TOTP(decrypt_totp_secret(user.totp_secret_enc, str(user.id))).at(int(time.time()) + 30)


def test_dashboard_egress_approval_needs_mfa_and_a_second_admin(client, login_as, db, kv, capsys):
    a = login_as(["platform_admin"], username="admin_a")
    client.post("/api/v1/integrations", headers=H, json={"template": "virustotal", "credentials": {"api_key": "k"}})
    assert client.post("/api/v1/integrations/egress/www.virustotal.com/refuse", headers=H).status_code == 200   # revoked
    # approving it again is deliberate. Only one administrator: the requester may, with a fresh MFA code
    assert client.post("/api/v1/integrations/egress/www.virustotal.com/approve", headers=H, json={"code": "000000"}).status_code == 401
    assert db.query(AuditLog).filter(AuditLog.action == "egress.approve", AuditLog.outcome == "failure").count() == 1
    r = client.post("/api/v1/integrations/egress/www.virustotal.com/approve", headers=H, json={"code": _next_code(db, a)})
    assert r.status_code == 200, r.text
    capsys.readouterr()
    egress.main(["approved"])
    assert capsys.readouterr().out == "www.virustotal.com\n"
    # a second administrator now exists: a host requested by A must be approved by someone else
    client.post("/api/v1/integrations", headers=H, json={"template": "otx", "credentials": {"api_key": "k"}})
    assert client.post("/api/v1/integrations/egress/otx.alienvault.com/refuse", headers=H).status_code == 200
    from tests.conftest import make_user
    make_user(db, "admin_b", ["platform_admin"], totp="JBSWY3DPEHPK3PXP")
    rows = {h["host"]: h for h in client.get("/api/v1/integrations/egress").json()["hosts"]}
    assert rows["otx.alienvault.com"]["can_approve"] is False and rows["otx.alienvault.com"]["used_by"] == ["AlienVault OTX"]
    assert client.post("/api/v1/integrations/egress/otx.alienvault.com/approve", headers=H,
                       json={"code": _next_code(db, a)}).status_code == 409
    client.post("/api/v1/auth/logout", headers=H)
    b = login_as(["platform_admin"], username="admin_c")
    assert client.post("/api/v1/integrations/egress/otx.alienvault.com/approve", headers=H,
                       json={"code": _next_code(db, b)}).status_code == 200
    # internal names are never approved; revoking is audited
    db.add(EgressHost(host="files.corp", status="pending", requested_by="x", requested_at=datetime.now(UTC)))
    db.commit()
    assert client.post("/api/v1/integrations/egress/files.corp/approve", headers=H,
                       json={"code": _next_code(db, b)}).status_code == 400
    assert client.post("/api/v1/integrations/egress/www.virustotal.com/refuse", headers=H).status_code == 200
    assert db.query(AuditLog).filter(AuditLog.action == "egress.revoked").count() == 3
    capsys.readouterr()
    egress.main(["approved"])
    assert capsys.readouterr().out == "otx.alienvault.com\n"
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["soc_lead"])
    assert client.get("/api/v1/integrations/egress").status_code == 403


RSS = b"""<?xml version="1.0"?><rss version="2.0"><channel><title>PSIRT</title>
<item><title>FortiOS heap overflow</title><link>https://example.org/psirt/1</link>
<description>&lt;b&gt;Critical&lt;/b&gt; fix for CVE-2026-12345 in SSL-VPN.</description>
<pubDate>Thu, 03 Dec 2026 10:00:00 GMT</pubDate><guid>psirt-1</guid></item>
<item><title>Bad link</title><link>javascript:alert(1)</link></item></channel></rss>"""


def test_advisory_feeds_and_editable_vulnerability_feeds(client, login_as, db, kv, monkeypatch):
    items = providers.parse_advisories(RSS, "advisory_feed-1", "high")
    assert items[0]["title"] == "FortiOS heap overflow (CVE-2026-12345)" and items[0]["url"] == "https://example.org/psirt/1"
    assert "<b>" not in items[0]["summary"] and items[1]["url"] is None
    with pytest.raises(providers.ServiceError):
        providers.parse_advisories(b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aa">]><rss/>', "s", "high")
    login_as(["platform_admin"])
    r = client.post("/api/v1/integrations", headers=H, json={"template": "advisory_feed", "label": "Fortinet PSIRT",
                                                               "values": {"url": "https://filestore.fortinet.com/fortiguard/rss/ir.xml"}})
    assert r.status_code == 201 and r.json()["category"] == "Vulnerability feeds"
    egress.main(["decide", "filestore.fortinet.com", "approved", "root"])
    monkeypatch.setattr(providers, "feed_fetch", lambda c, st: RSS)
    db.expire_all()
    assert sources.run_feed(db, "advisory_feed-1") is True
    # built-in vulnerability feeds: switch NVD off and narrow it, from the page
    r = client.put("/api/v1/integrations/public_feeds/settings", headers=H, json={"values": {"nvd": 0, "nvd_days": 3}})
    assert r.status_code == 200 and r.json()["settings"]["nvd"] == 0
    db.expire_all()
    assert [j[0] for j in feeds._jobs()][:1] == ["cisa_kev"] and "nvd" not in [j[0] for j in feeds._jobs()]
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["soc_analyst"])
    adv = client.get("/api/v1/intel/summary").json()["advisories"]
    fortios = next(a for a in adv if a["title"].startswith("FortiOS heap overflow"))
    assert fortios["source"] == "Fortinet PSIRT" and fortios["url"] == "https://example.org/psirt/1"


def test_feed_with_nothing_new_keeps_its_indicators(client, login_as, db, kv, monkeypatch):
    login_as(["platform_admin"])
    client.post("/api/v1/integrations", headers=H, json={"template": "otx", "credentials": {"api_key": "k"}})
    egress.main(["decide", "otx.alienvault.com", "approved", "root"])
    monkeypatch.setattr(vault, "read_kv", lambda path: kv[path])
    windows: list[str] = []

    def feed(creds, st, since):
        windows.append(since)
        return [("ip", "203.0.113.77", "OTX pulse: x"), ("domain", "bad.example.net", "OTX pulse: y")] if len(windows) == 1 else []
    monkeypatch.setitem(providers.FEED, "otx", feed)
    db.expire_all()
    assert sources.run_feed(db, "otx") is True
    assert sources.run_feed(db, "otx") is True                         # nothing new: still a success
    st = db.get(FeedStatus, "otx")
    assert st.last_error is None and st.items_total == 2
    assert db.query(Indicator).filter(Indicator.source == "otx").count() == 2
    assert windows[0] == windows[1] or windows[0][:13] == windows[1][:13]   # always the last 30 days, not since last run
