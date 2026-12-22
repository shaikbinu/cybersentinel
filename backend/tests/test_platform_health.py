from datetime import UTC, datetime, timedelta

import pytest

from cybersentinel import platform_health, vault
from cybersentinel.models import AuditLog, ConnectorStatus, Endpoint, Integration

from .conftest import H

SHARE = "c2hhcmUtdGhhdC1tdXN0LW5ldmVyLWJlLXN0b3JlZA=="


class FakeBao:
    """OpenBao's seal endpoints: three valid shares unseal it."""

    def __init__(self, sealed=True):
        self.sealed, self.progress, self.calls = sealed, 0, []

    def __call__(self, method, path, token=None, body=None):
        self.calls.append((method, path, body))
        if path == "sys/seal-status":
            return {"sealed": self.sealed, "t": 3, "n": 5, "progress": self.progress}
        if path == "sys/unseal":
            if body.get("reset"):
                self.progress = 0
            elif body.get("key") != SHARE:
                raise vault.VaultError("OpenBao answered 400 for sys/unseal")
            else:
                self.progress += 1
                if self.progress >= 3:
                    self.sealed, self.progress = False, 0
            return {"sealed": self.sealed, "progress": self.progress, "t": 3}
        raise AssertionError(path)


@pytest.fixture
def bao(monkeypatch):
    fake = FakeBao()
    monkeypatch.setattr(vault, "_call", fake)
    return fake


def _status(db, name, minutes_ago, error=None):
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name=name, last_attempt=now, last_success=now - timedelta(minutes=minutes_ago),
                           last_error=error, detail={}))


def _endpoint(db, ext, name, hours_ago, source="wazuh"):
    now = datetime.now(UTC)
    db.add(Endpoint(source=source, external_id=ext, name=name, status="disconnected", groups=[],
                    last_seen=now - timedelta(hours=hours_ago), updated_at=now, details={}))


def test_sealed_vault_stale_source_and_silent_agents(db, bao):
    _status(db, "fortigate", 90, "credentials not readable from OpenBao: OpenBao is sealed")
    _status(db, "wazuh", 2)
    _status(db, "active_directory", 600)          # daily job: 10 hours is fine
    _endpoint(db, "001", "PC-FINANCE-01", 30)
    _endpoint(db, "002", "PC-OLD", 24 * 60)        # retired (60 days): not reported
    _endpoint(db, "003", "PC-OK", 1)
    db.commit()
    probs = platform_health.problems(db)
    keys = [p["key"] for p in probs]
    assert keys == ["vault", "source:fortigate", "agents"]
    assert probs[0]["severity"] == "critical" and "sealed" in probs[0]["title"]
    assert "No data from FortiGate for 90 min" == probs[1]["title"]
    assert "Most likely because OpenBao is sealed" in probs[1]["detail"]
    assert probs[2]["title"] == "1 agent stopped reporting"
    assert "PC-FINANCE-01: Wazuh, 30 h" in probs[2]["detail"] and "PC-OLD" not in probs[2]["detail"]


def test_switched_off_source_and_healthy_platform(db, bao):
    bao.sealed = False
    _status(db, "sentinelone", 500)
    db.add(Integration(name="sentinelone", enabled=False, settings={}, secret_fields=[]))
    _status(db, "wazuh", 5)
    db.commit()
    assert platform_health.problems(db) == []


def test_wazuh_running_but_storing_no_alerts(db, bao):
    bao.sealed = False
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name="wazuh", last_attempt=now, last_success=now,
                           detail={"new_alerts": 0, "newest_alert": (now - timedelta(hours=5)).isoformat()}))
    db.commit()
    probs = platform_health.problems(db, now)
    assert [p["key"] for p in probs] == ["quiet:wazuh"]
    assert probs[0]["severity"] == "high" and probs[0]["title"] == "Wazuh has stored no new alerts for 5 h"
    assert "Filebeat" in probs[0]["detail"] and not any(c in probs[0]["detail"] for c in "()[]{}*_")
    row = db.get(ConnectorStatus, "wazuh")
    row.detail = {"new_alerts": 0, "newest_alert": None}               # nothing in yesterday's or today's index
    db.commit()
    assert platform_health.problems(db, now)[0]["title"] == "Wazuh has stored no alerts since yesterday"
    row.detail = {"new_alerts": 3, "newest_alert": (now - timedelta(minutes=4)).isoformat()}
    db.commit()
    assert platform_health.problems(db, now) == []
    row.detail = {"new_alerts": 0}                                     # not measured this pass: no guess
    db.commit()
    assert platform_health.problems(db, now) == []


def test_clear_ndr_answering_but_holding_no_alerts(db, bao):
    bao.sealed = False
    now = datetime.now(UTC)
    ms = lambda dt: int(dt.timestamp() * 1000)   # noqa: E731
    db.add(ConnectorStatus(name="clear_ndr", last_attempt=now, last_success=now,
                           detail={"new_alerts": 0, "day_total": 0, "day_total_at": ms(now - timedelta(minutes=20))}))
    db.commit()
    probs = platform_health.problems(db, now)
    assert [p["key"] for p in probs] == ["quiet:clear_ndr"] and probs[0]["severity"] == "high"
    assert probs[0]["title"] == "Clear NDR has stored no alerts in the last 24 hours"
    assert "fluentd" in probs[0]["detail"] and not any(c in probs[0]["detail"] for c in "()[]{}*_")
    row = db.get(ConnectorStatus, "clear_ndr")
    for detail in ({"day_total": 4, "day_total_at": ms(now)},                           # Clear NDR holds alerts
                   {"day_total": 0, "day_total_at": ms(now - timedelta(hours=5))},      # an old count: no guess
                   {"day_total": None, "day_total_at": None}, {"day_total": 0}, {}):   # not counted yet
        row.detail = detail
        db.commit()
        assert platform_health.problems(db, now) == [], detail
    row.detail = {"day_total": 0, "day_total_at": ms(now)}
    db.add(Integration(name="clear_ndr", enabled=False, settings={}, secret_fields=[]))  # switched off: not reported
    db.commit()
    assert platform_health.problems(db, now) == []


def test_vault_unreachable_is_reported(db, monkeypatch):
    def down(*a, **k):
        raise vault.VaultError("OpenBao not reachable: timed out")
    monkeypatch.setattr(vault, "_call", down)
    probs = platform_health.problems(db)
    assert probs[0]["key"] == "vault" and "not reachable" in probs[0]["title"]


def test_platform_endpoint_and_health_tile(client, login_as, bao):
    login_as(["customer_viewer"])
    r = client.get("/api/v1/dashboard/platform")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["vault"]["sealed"] is True and body["can_unseal"] is False
    assert body["problems"][0]["key"] == "vault"
    tiles = {c["name"]: c for c in client.get("/api/v1/dashboard/health").json()["components"]}
    assert tiles["OpenBao (secrets)"]["status"] == "down"
    assert "0 of 3" in tiles["OpenBao (secrets)"]["detail"]


def test_unseal_needs_admin(client, login_as, bao):
    login_as(["soc_lead"])
    r = client.post("/api/v1/dashboard/platform/unseal", json={"key": SHARE}, headers=H)
    assert r.status_code == 403
    assert not any(c[1] == "sys/unseal" for c in bao.calls)


def test_unseal_three_shares_never_stored(client, login_as, db, bao):
    login_as(["platform_admin"])
    assert client.get("/api/v1/dashboard/platform").json()["can_unseal"] is True
    r = client.post("/api/v1/dashboard/platform/unseal", json={"key": "wrong-share-123"}, headers=H)
    assert r.status_code == 400
    for expected in (1, 2):
        r = client.post("/api/v1/dashboard/platform/unseal", json={"key": f"  {SHARE} "}, headers=H)
        assert r.status_code == 200, r.text
        assert r.json()["vault"]["progress"] == expected and r.json()["vault"]["sealed"] is True
    r = client.post("/api/v1/dashboard/platform/unseal", json={"reset": True}, headers=H)
    assert r.json()["vault"]["progress"] == 0
    for _ in range(3):
        r = client.post("/api/v1/dashboard/platform/unseal", json={"key": SHARE}, headers=H)
    assert r.json()["vault"]["sealed"] is False
    # Already unsealed: nothing more is sent to OpenBao
    n = len(bao.calls)
    assert client.post("/api/v1/dashboard/platform/unseal", json={"key": SHARE}, headers=H).status_code == 200
    assert not any(c[1] == "sys/unseal" for c in bao.calls[n:])
    rows = db.query(AuditLog).filter(AuditLog.action == "vault.unseal").order_by(AuditLog.id).all()
    assert [r.details["result"] for r in rows] == ["rejected", "accepted", "accepted", "reset",
                                                    "accepted", "accepted", "accepted"]
    assert rows[0].outcome == "failure" and rows[-1].details["sealed"] is False
    for row in rows:
        assert SHARE not in str(row.details) and "wrong-share" not in str(row.details)


def test_unseal_input_checked(client, login_as, bao):
    login_as(["platform_admin"])
    assert client.post("/api/v1/dashboard/platform/unseal", json={}, headers=H).status_code == 422
    r = client.post("/api/v1/dashboard/platform/unseal", json={"key": "short"}, headers=H)
    assert r.status_code == 422 and "short" not in r.text


def test_run_announces_once_and_reports_recovery(db, bao):
    sent = []

    def send(_db, new, recovered):
        sent.append(([p["key"] for p in new], [r["title"] for r in recovered]))
        return True

    now = datetime.now(UTC)
    assert platform_health.run(db, now, send) == {"problems": 1, "announced": 1, "recovered": 0}
    assert platform_health.run(db, now + timedelta(minutes=1), send)["announced"] == 0
    bao.sealed = False
    assert platform_health.run(db, now + timedelta(minutes=2), send) == {"problems": 0, "announced": 0, "recovered": 1}
    assert sent == [(["vault"], []), ([], ["OpenBao is sealed: connectors cannot read their credentials"])]


def test_platform_card_and_no_channel(db):
    from cybersentinel import notify
    new = [{"key": "agents", "severity": "medium", "title": "2 agents stopped reporting", "detail": "PC-1; PC-2"}]
    rec = [{"title": "OpenBao is sealed", "first_seen": "2026-12-13T15:18:00+00:00",
            "ended": "2026-12-14T10:02:00+00:00"}]
    text = str(notify.platform_card(new, rec))
    assert "Problem: 2 agents stopped reporting" in text and "PC-1" in text
    assert "Resolved: OpenBao is sealed" in text and "2026-12-13 15:18 UTC" in text
    assert "PC-1" not in str(notify.platform_card(new, rec, minimal=True))
    assert notify.post_platform(db, new, rec) is True     # no Teams channel: nothing to wait for


def test_run_keeps_unsent_messages(db, bao):
    attempts = []

    def send(_db, new, recovered):
        attempts.append((len(new), len(recovered)))
        return len(attempts) > 2          # the Teams URL is in OpenBao: not readable while sealed

    now = datetime.now(UTC)
    platform_health.run(db, now, send)
    bao.sealed = False
    platform_health.run(db, now + timedelta(minutes=1), send)   # recovered, but still not delivered
    out = platform_health.run(db, now + timedelta(minutes=2), send)
    # The problem ended before it could be announced: the kept message says what it was, from when to when
    assert attempts == [(1, 0), (0, 1), (0, 1)]
    assert out == {"problems": 0, "announced": 0, "recovered": 1}
    platform_health.run(db, now + timedelta(minutes=3), send)
    assert len(attempts) == 3                     # nothing left to send
