# ruff: noqa: E501
"""Escalation timers, Microsoft Teams notifications and automatic lookups for high and critical incidents."""

from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import egress, escalation, notify, sources, vault
from cybersentinel.models import (
    Alert,
    AuditLog,
    Incident,
    IncidentAlert,
    IncidentNote,
    Integration,
    Lookup,
    Notification,
)
from cybersentinel.routers import integrations as router

H = {"X-CS-Request": "1"}
HOOK = "https://prod-12.westeurope.logic.azure.com:443/workflows/0a1b/triggers/manual/paths/invoke?api-version=2016-06-01&sig=TopSecretSig123"


@pytest.fixture
def kv(monkeypatch):
    store: dict = {}

    def write(path, values, merge=True):
        store.setdefault(path, {}).update(values)
        return sorted(store[path])
    monkeypatch.setattr(router, "write_kv", write)
    monkeypatch.setattr(vault, "read_kv", lambda path: store[path])
    return store


def _incident(db, severity="critical", minutes_ago=0, title="Ransomware on web01", **kw):
    t = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    inc = Incident(title=title, severity=severity, status=kw.pop("status", "new"), rule="high_level",
                   dedup_key=f"k{title}{minutes_ago}{severity}", summary="", agent_name="web01", src_ip=None, mitre_ids=[],
                   alert_count=2, first_seen=t, last_seen=datetime.now(UTC), created_at=t, updated_at=t, **kw)
    db.add(inc)
    db.commit()
    return inc


def test_escalation_timers(db):
    now = datetime.now(UTC)
    late = _incident(db, "critical", 20)                       # critical timer: 15 minutes
    early = _incident(db, "high", 30)                          # high timer: 60 minutes
    taken = _incident(db, "critical", 20, title="taken", assignee="alice")
    moved = _incident(db, "critical", 20, title="moved", status="investigating")
    old = _incident(db, "critical", 3 * 24 * 60, title="old backlog")
    medium = _incident(db, "medium", 600, title="medium")      # no timer for medium by default
    assert escalation.run(db, now) == [late.id]
    db.expire_all()
    assert db.get(Incident, late.id).escalation_level == 1
    assert all(db.get(Incident, i.id).escalation_level == 0 for i in (early, taken, moved, old, medium))
    note = db.query(IncidentNote).filter(IncidentNote.incident_id == late.id).one()
    assert "not picked up within 15 minutes" in note.text
    assert db.query(AuditLog).filter(AuditLog.action == "incident.escalated").count() == 1
    assert escalation.run(db, now) == []                       # once per level
    assert escalation.run(db, now + timedelta(minutes=11)) == [late.id]   # twice the timer: 30 minutes
    assert escalation.run(db, now + timedelta(hours=2)) == [early.id]     # the high one, at 60 minutes
    db.expire_all()
    assert db.get(Incident, late.id).escalation_level == 2
    assert escalation.run(db, now + timedelta(hours=5)) == [early.id]     # its second level; the critical one is done
    db.expire_all()
    assert db.get(Incident, early.id).status == "new" and db.get(Incident, early.id).severity == "high"   # nothing else changes


def test_escalation_policy_api(client, login_as, db):
    _incident(db, "critical", 5)
    login_as(["soc_analyst"])
    assert client.get("/api/v1/incidents/escalation").json()["critical"] == 15
    rows = client.get("/api/v1/incidents").json()
    assert rows[0]["escalation_level"] == 0 and rows[0]["escalation_due_at"]
    body = {"enabled": True, "critical": 10, "high": 0, "medium": 0, "low": 0}
    assert client.put("/api/v1/incidents/escalation", headers=H, json=body).status_code == 403
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["soc_lead"])
    assert client.put("/api/v1/incidents/escalation", headers=H, json={**body, "critical": 2000}).status_code == 422
    r = client.put("/api/v1/incidents/escalation", headers=H, json=body)
    assert r.status_code == 200 and r.json()["critical"] == 10 and r.json()["high"] == 0
    log = db.query(AuditLog).filter(AuditLog.action == "incident.escalation_policy").one()
    assert log.details["to"]["minutes"]["critical"] == 10 and log.details["from"]["minutes"]["critical"] == 15
    assert escalation.policy(db)["minutes"]["high"] == 0
    client.put("/api/v1/incidents/escalation", headers=H, json={**body, "enabled": False})
    assert client.get("/api/v1/incidents").json()[0]["escalation_due_at"] is None
    db.expire_all()
    assert escalation.run(db, datetime.now(UTC) + timedelta(hours=1)) == []


def test_webhook_url_check():
    assert notify.webhook_host(HOOK) == "prod-12.westeurope.logic.azure.com"
    assert notify.webhook_host("https://abc.12.environment.api.powerplatform.com:443/powerautomate/x?sig=y").endswith(".api.powerplatform.com")
    for bad in ("http://prod-1.westeurope.logic.azure.com/x", "https://hooks.example.com/x", "https://203.0.113.9/x",
                "https://prod-1.westeurope.logic.azure.com:8443/x", "https://u:p@prod-1.westeurope.logic.azure.com/x"):
        with pytest.raises(ValueError):
            notify.webhook_host(bad)


def test_teams_channel_posts_new_incidents_and_escalations(client, login_as, db, kv, monkeypatch):
    sent: list[dict] = []
    monkeypatch.setattr(notify, "post", lambda url, payload: sent.append({"url": url, "payload": payload}))
    backlog = _incident(db, "critical", 20, title="Backlog before the channel")
    login_as(["platform_admin"])
    assert client.post("/api/v1/integrations", headers=H, json={"template": "teams", "credentials": {"webhook_url": "https://hooks.example.com/x"}}).status_code == 400
    r = client.post("/api/v1/integrations", headers=H, json={"template": "teams", "label": "SOC channel", "credentials": {"webhook_url": HOOK}})
    assert r.status_code == 201, r.text
    card = r.json()
    assert card["name"] == "teams-1" and card["secrets_set"] == ["webhook_url"]
    assert card["egress"] == [{"host": "prod-12.westeurope.logic.azure.com", "status": "pending"}]
    assert "TopSecretSig" not in r.text and kv["connectors/teams-1"] == {"webhook_url": HOOK}
    assert "TopSecretSig" not in str([a.details for a in db.query(AuditLog).all()])
    # nothing is queued before the webhook's host is approved
    db.expire_all()
    assert notify.run(db) == {"escalated": 1, "queued": 0, "sent": 0} and sent == []   # the timers still run
    egress.main(["decide", "prod-12.westeurope.logic.azure.com", "approved", "root"])
    fresh = _incident(db, "critical", 0, title="New [link](https://evil.example) *ransomware*")
    low = _incident(db, "medium", 0, title="Medium thing")
    db.expire_all()
    out = notify.run(db)
    assert out == {"escalated": 0, "queued": 2, "sent": 2}
    events = {(n.incident_id, n.event) for n in db.query(Notification).all()}
    assert events == {(fresh.id, "incident"), (backlog.id, "escalation-1")}   # backlog: only its escalation; medium: below the channel's severity
    assert all(s["url"] == HOOK for s in sent)
    text = str([s["payload"] for s in sent])
    assert f"CRITICAL incident #{fresh.id}" in text and f"#{backlog.id} has not been picked up" in text
    assert "](https" not in text and "*ransomware*" not in text and "Medium thing" not in text   # no markdown links or markup
    # each message once
    sent.clear()
    db.expire_all()
    assert notify.run(db) == {"escalated": 0, "queued": 0, "sent": 0} and sent == []
    # minimal content: no title or asset
    client.put("/api/v1/integrations/teams-1/settings", headers=H, json={"values": {"content": "minimal", "min_severity": "medium"}})
    db.expire_all()
    notify.run(db)
    assert len(sent) == 1 and "Medium thing" not in str(sent[0]["payload"]) and f"#{low.id}" in str(sent[0]["payload"])
    # a closed incident's waiting message is skipped
    other = _incident(db, "high", 0, title="Closed soon")
    db.expire_all()
    notify.collect(db)
    db.get(Incident, other.id).status = "resolved"
    db.commit()
    sent.clear()
    notify.send(db)
    assert sent == [] and db.query(Notification).filter(Notification.incident_id == other.id).one().status == "skipped"


def test_teams_test_message_and_failures(client, login_as, db, kv, monkeypatch):
    from cybersentinel.providers import ServiceError
    login_as(["platform_admin"])
    client.post("/api/v1/integrations", headers=H, json={"template": "teams", "credentials": {"webhook_url": HOOK}})
    egress.main(["decide", "prod-12.westeurope.logic.azure.com", "approved", "root"])
    posted: list[dict] = []
    monkeypatch.setattr(notify, "post", lambda url, payload: posted.append(payload))
    db.expire_all()
    sources.answer_tests(db)
    db.expire_all()
    assert db.get(Integration, "teams-1").test_result["ok"] is True and "test message" in str(posted[0])

    def refuse(url, payload):
        raise ServiceError("Teams refused the webhook (404): it may have been removed; paste a new URL")
    monkeypatch.setattr(notify, "post", refuse)
    inc = _incident(db, "high", 0)
    db.expire_all()
    assert notify.run(db)["sent"] == 0
    n = db.query(Notification).filter(Notification.incident_id == inc.id).one()
    assert n.status == "pending" and n.attempts == 1 and "refused" in n.error and "TopSecret" not in n.error
    card = next(c for c in client.get("/api/v1/integrations").json()["integrations"] if c["name"] == "teams-1")
    assert "refused the webhook" in card["status"]["last_error"]


def _alert_incident(db, ip, severity, n):
    now = datetime.now(UTC)
    a = Alert(source="wazuh", external_id=f"x/{ip}/{n}", ts=now, severity=severity, level=12, rule_id="1", rule_description="r",
              rule_groups=[], mitre_ids=[], mitre_tactics=[], agent_name="web01", src_ip=ip,
              raw={"syscheck": {"sha256_after": str(n) * 64}, "data": {"dstip": "10.0.0.9"}})
    inc = Incident(title="t", severity=severity, status="new", rule="high_level", dedup_key=f"k{ip}{n}", summary="",
                   src_ip=ip, mitre_ids=[], alert_count=1, first_seen=now, last_seen=now)
    db.add_all([a, inc])
    db.flush()
    db.add(IncidentAlert(incident_id=inc.id, alert_id=a.id))
    db.commit()
    return inc


def test_high_and_critical_incidents_are_looked_up_automatically(client, login_as, db, kv):
    login_as(["platform_admin"])
    r = client.post("/api/v1/integrations", headers=H, json={"template": "virustotal", "credentials": {"api_key": "k"}})
    assert r.json()["settings"]["auto_lookup"] == 0 and r.json()["settings"]["auto_lookup_high"] == 1
    egress.main(["decide", "www.virustotal.com", "approved", "root"])
    high = _alert_incident(db, "203.0.113.60", "high", 1)
    handled = _alert_incident(db, "203.0.113.61", "medium", 2)
    handled.handled_auto = True                                 # medium and handled automatically: not looked up
    db.commit()
    db.expire_all()
    assert sources.auto_lookups(db) == 2                       # the high incident's address and file hash; internal 10.x never
    got = {(x.kind, x.value, x.incident_id, x.trigger) for x in db.query(Lookup).all()}
    assert got == {("ip", "203.0.113.60", high.id, "auto"), ("sha256", "1" * 64, high.id, "auto")}
    logs = db.query(AuditLog).filter(AuditLog.action == "intel.lookup").all()
    assert {x.details["trigger"] for x in logs} == {"auto_high"}
    # a medium incident that still needs action is looked up too (its address and file hash)
    medium = _alert_incident(db, "203.0.113.62", "medium", 3)
    assert sources.auto_lookups(db) == 2
    assert {x.value for x in db.query(Lookup).filter(Lookup.incident_id == medium.id)} == {"203.0.113.62", "3" * 64}
    db.query(Lookup).filter(Lookup.incident_id == medium.id).delete()
    db.query(Incident).filter(Incident.id == medium.id).update({"status": "resolved"})
    db.commit()
    # a failed automatic lookup is not queued again for 6 hours
    for x in db.query(Lookup).all():
        x.status, x.done_at = "error", datetime.now(UTC)
    db.commit()
    assert sources.auto_lookups(db) == 0
    # switched off: nothing for high incidents either
    client.put("/api/v1/integrations/virustotal/settings", headers=H, json={"values": {"auto_lookup_high": 0}})
    db.query(Lookup).delete()
    db.commit()
    db.expire_all()
    assert sources.auto_lookups(db) == 0
