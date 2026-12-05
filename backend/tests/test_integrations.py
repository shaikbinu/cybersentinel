# ruff: noqa: E501
"""Integrations page: switches, credentials into OpenBao (never returned), settings, connection tests."""

import pytest

from cybersentinel import feeds, integrations
from cybersentinel.connectors import wazuh
from cybersentinel.models import AuditLog, Integration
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
    cards = {c["name"]: c for c in client.get("/api/v1/integrations").json()}
    assert cards["wazuh"]["available"] and cards["wazuh"]["enabled"]
    assert not cards["fortigate"]["available"] and cards["fortigate"]["planned"] == "module 8"
    assert client.put("/api/v1/integrations/fortigate/enabled", headers=H, json={"enabled": True}).status_code == 409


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
    card = next(c for c in client.get("/api/v1/integrations").json() if c["name"] == "wazuh")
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
    from datetime import UTC, datetime
    r.test_requested_at = datetime.now(UTC)
    db.commit()
    feeds.answer_tests()
    db.expire_all()
    assert db.get(Integration, "misp").test_result["ok"] is False   # MISP not set up here
