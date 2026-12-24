"""Multi-customer separation, the once-a-minute work of the intel worker: escalation timers, messages to the
notification channels and the platform health check run for one customer at a time, and a setting (escalation
policy, organisation, Sysmon coverage) can be one customer's own."""

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from cybersentinel import escalation, feeds, notify, orgsettings, platform_health, sources, sysmon, vault
from cybersentinel.db import scope_of, set_scope
from cybersentinel.models import ConnectorStatus, EgressHost, Incident, Integration, Setting

from .conftest import first_customer, make_customer

HOST = "prod-12.westeurope.logic.azure.com"
UNSEALED = {"sealed": False, "t": 3, "progress": 0}


def _incident(db, customer: int, title: str, minutes_ago: int = 0) -> int:
    set_scope(db, customer)
    t = datetime.now(UTC) - timedelta(minutes=minutes_ago)
    inc = Incident(title=title, severity="critical", status="new", rule="high_level", dedup_key=f"k-{title}",
                   summary="", agent_name="web01", src_ip=None, mitre_ids=[], alert_count=1, first_seen=t,
                   last_seen=datetime.now(UTC), created_at=t, updated_at=t)
    db.add(inc)
    db.commit()
    iid = inc.id
    db.expunge_all()
    set_scope(db, None)
    return iid


def _channel(db, customer: int) -> None:
    set_scope(db, customer)
    db.add(Integration(name="teams-1", template="teams", enabled=True, secret_fields=["webhook_url"],
                       settings={"webhook_host": HOST}, created_at=datetime.now(UTC) - timedelta(hours=1)))
    db.commit()
    db.expunge_all()
    set_scope(db, None)


def test_each_customers_channel_gets_its_own_incidents_only(db, monkeypatch):
    a, b = first_customer(db), make_customer(db)
    _channel(db, a)
    _channel(db, b)
    db.add(EgressHost(host=HOST, status="approved", requested_by="test"))
    db.commit()
    monkeypatch.setattr(sources, "_creds_cache", {})
    monkeypatch.setattr(vault, "read_kv", lambda path: {"webhook_url": f"https://{HOST}/{path}"})
    monkeypatch.setattr(vault, "_call", lambda *_a, **_k: UNSEALED)
    sent: dict[str, list[str]] = {}
    monkeypatch.setattr(notify, "post", lambda url, payload: sent.setdefault(url, []).append(str(payload)))
    ours = _incident(db, a, "Ransomware at alphasite")
    theirs = _incident(db, b, "Ransomware at betasite", minutes_ago=20)   # past the critical timer: escalated too

    feeds._minute_round()
    to_a, to_b = f"https://{HOST}/connectors/teams-1", f"https://{HOST}/customers/{b}/connectors/teams-1"
    assert set(sent) == {to_a, to_b}                 # each channel with its own customer's webhook
    assert len(sent[to_a]) == 1 and "alphasite" in sent[to_a][0] and "betasite" not in sent[to_a][0]
    assert len(sent[to_b]) == 2 and all("betasite" in m and "alphasite" not in m for m in sent[to_b])

    rows = db.execute(text("SELECT customer_id, incident_id, event FROM core.notifications")).all()
    assert {tuple(r) for r in rows} == {(a, ours, "incident"), (b, theirs, "incident"), (b, theirs, "escalation-1")}
    notes = db.execute(text("SELECT customer_id, incident_id FROM events.incident_notes")).all()
    assert [tuple(r) for r in notes] == [(b, theirs)]            # the escalation note is the incident's customer's
    audited = db.execute(text("SELECT customer_id FROM audit.audit_log WHERE action = 'incident.escalated'"))
    assert audited.scalars().all() == [b]

    sent.clear()
    feeds._minute_round()                                        # each message once
    assert sent == {}


def test_one_customers_failure_does_not_stop_the_next(db, monkeypatch):
    a, b = first_customer(db), make_customer(db)
    monkeypatch.setattr(vault, "_call", lambda *_a, **_k: UNSEALED)
    late = _incident(db, b, "Ransomware at betasite", minutes_ago=20)
    real = notify.run

    def run(session):
        if scope_of(session) == a:
            raise RuntimeError("the first customer's round broke")
        return real(session)

    monkeypatch.setattr(notify, "run", run)
    feeds._minute_round()
    level = db.execute(text("SELECT escalation_level FROM events.incidents WHERE id = :i"), {"i": late})
    assert level.scalar_one() == 1


def test_a_customer_can_have_its_own_escalation_policy(db):
    a, b = first_customer(db), make_customer(db)
    escalation.save(db, True, {"critical": 30, "high": 120}, None)        # all customers: the platform's policy
    db.commit()
    set_scope(db, b)
    assert escalation.policy(db)["minutes"]["critical"] == 30             # no own policy yet: the platform's
    escalation.save(db, True, {"critical": 5}, None)
    db.commit()
    assert escalation.policy(db)["minutes"] == {"critical": 5, "high": 0, "medium": 0, "low": 0}
    set_scope(db, a)
    assert escalation.policy(db)["minutes"]["critical"] == 30
    set_scope(db, None)
    assert escalation.policy(db)["minutes"]["critical"] == 30
    owners = db.execute(text("SELECT customer_id FROM core.settings WHERE key = 'escalation' "
                             "ORDER BY customer_id NULLS FIRST")).scalars().all()
    assert owners == [None, b]

    late_a = _incident(db, a, "Ransomware at alphasite", minutes_ago=10)
    late_b = _incident(db, b, "Ransomware at betasite", minutes_ago=10)
    set_scope(db, b)
    assert escalation.run(db) == [late_b]                                 # 10 minutes: past its own 5
    set_scope(db, a)
    assert escalation.run(db) == [] and late_a                            # not past the platform's 30
    set_scope(db, None)


def test_organisation_settings_and_sysmon_coverage_are_each_customers_own(db):
    a, b = first_customer(db), make_customer(db)
    body = {"name": "Alpha", "work_start": 7, "work_end": 15, "work_days": [1, 2, 3, 4, 7]}
    set_scope(db, a)
    orgsettings.save(db, body, None)
    sysmon._save(db, {"agents": {"001": {"running": True}}}, datetime.now(UTC))
    set_scope(db, b)
    assert orgsettings.get(db)["name"] == "" and sysmon.state(db) == {}
    orgsettings.save(db, {**body, "name": "Beta"}, None)
    db.commit()
    assert orgsettings.get(db)["name"] == "Beta"
    assert db.execute(text("SELECT count(*) FROM core.settings")).scalar_one() == 1   # never the other's rows
    set_scope(db, a)
    assert orgsettings.get(db)["name"] == "Alpha" and sysmon.state(db)["agents"] == {"001": {"running": True}}
    set_scope(db, None)
    assert orgsettings.get(db)["name"] == "Alpha"     # all customers, no platform value: the first customer's


def test_a_customer_session_cannot_change_the_platforms_value(db):
    b = make_customer(db)
    Setting.write(db, "escalation", {"enabled": True, "minutes": {"critical": 30}})
    db.commit()
    set_scope(db, b)
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE core.settings SET value = '{}' WHERE key = 'escalation'"))
    db.rollback()
    set_scope(db, None)
    assert escalation.policy(db)["minutes"]["critical"] == 30


def test_platform_health_is_checked_and_remembered_per_customer(db, monkeypatch):
    a, b = first_customer(db), make_customer(db)
    monkeypatch.setattr(vault, "_call", lambda *_a, **_k: UNSEALED)
    now = datetime.now(UTC)
    for cid, minutes in ((a, 5), (b, 90)):
        set_scope(db, cid)
        db.add(ConnectorStatus(name="wazuh", last_attempt=now, last_success=now - timedelta(minutes=minutes),
                               last_error=None, detail={}))
        db.commit()
        db.expunge_all()
    sent = []

    def send(session, new, recovered):
        sent.append((scope_of(session), [p["key"] for p in new]))
        return True

    set_scope(db, a)
    assert platform_health.problems(db, now) == []
    assert platform_health.run(db, now, send)["announced"] == 0
    set_scope(db, b)
    assert [p["key"] for p in platform_health.problems(db, now)] == ["source:wazuh"]
    assert platform_health.run(db, now, send) == {"problems": 1, "announced": 1, "recovered": 0}
    assert platform_health.run(db, now, send)["announced"] == 0          # remembered, for this customer
    set_scope(db, a)
    platform_health.run(db, now, send)
    assert sent == [(b, ["source:wazuh"])]                               # only to the customer it concerns
    set_scope(db, None)                                                  # all customers: it says whose it is
    found = [(p["key"], p["title"]) for p in platform_health.problems(db, now)]
    assert found == [(f"source:wazuh@{b}", "Second customer: No data from Wazuh for 90 min")]
