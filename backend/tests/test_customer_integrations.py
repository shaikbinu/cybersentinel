"""Multi-customer separation, the Integrations page: with several customers each has its own sources and its own
place for credentials in OpenBao, and the services the platform runs once for everybody are kept apart."""

import pytest
from sqlalchemy import text

from cybersentinel import integrations
from cybersentinel.db import set_scope
from cybersentinel.models import Integration
from cybersentinel.routers import integrations as router

from .conftest import H, first_customer, make_customer

PAGE = "/api/v1/integrations"
SCOPE = "/api/v1/auth/scope"


@pytest.fixture
def kv(monkeypatch):
    store: dict = {}

    def write(path, values, merge=True):
        store.setdefault(path, {}).update(values)
        return sorted(store[path])
    monkeypatch.setattr(router, "write_kv", write)
    return store


def _names(page: dict) -> set[str]:
    return {c["name"] for c in page["integrations"]}


def test_one_customer_keeps_everything_on_one_page(client, login_as):
    login_as(["platform_admin"])
    page = client.get(PAGE).json()
    assert {"wazuh", "misp"} <= _names(page)
    assert page["scope"] == {"view": "all", "client": None, "collecting": True}


def test_each_customer_has_its_own_sources_and_the_shared_services_are_apart(client, login_as, db, kv):
    a, b = first_customer(db), make_customer(db)
    login_as(["platform_admin"])

    page = client.get(PAGE).json()                      # no customer chosen: what everybody shares
    assert page["scope"]["view"] == "platform"
    assert "misp" in _names(page) and "wazuh" not in _names(page)
    assert "virustotal" in {t["name"] for t in page["templates"]}
    assert "hibp" not in {t["name"] for t in page["templates"]}
    r = client.put(f"{PAGE}/wazuh/enabled", headers=H, json={"enabled": False})
    assert r.status_code == 409 and "choose the client first" in r.text
    assert client.post(PAGE, headers=H, json={"template": "hibp"}).status_code == 409

    assert client.post(SCOPE, headers=H, json={"customer_id": b}).status_code == 200
    page = client.get(PAGE).json()                      # the second customer: its own sources only
    assert page["scope"] == {"view": "client", "client": "Second customer", "collecting": False}
    assert "wazuh" in _names(page) and "misp" not in _names(page)
    assert "virustotal" not in {t["name"] for t in page["templates"]}
    r = client.put(f"{PAGE}/misp/enabled", headers=H, json={"enabled": False})
    assert r.status_code == 409 and "choose All clients" in r.text
    assert client.post(PAGE, headers=H, json={"template": "virustotal"}).status_code == 409

    creds = {"values": {"indexer_user": "reader", "indexer_password": "x" * 12}}
    assert client.put(f"{PAGE}/wazuh/credentials", headers=H, json=creds).status_code == 200
    assert list(kv) == [f"customers/{b}/connectors/wazuh"]           # its own branch in OpenBao
    assert client.put(f"{PAGE}/wazuh/enabled", headers=H, json={"enabled": False}).status_code == 200

    assert client.post(SCOPE, headers=H, json={"customer_id": a}).status_code == 200
    page = client.get(PAGE).json()                      # the first customer: untouched by the other one
    assert page["scope"]["collecting"] is True
    wazuh = next(c for c in page["integrations"] if c["name"] == "wazuh")
    assert wazuh["enabled"] is True and wazuh["secrets_set"] == []
    assert client.put(f"{PAGE}/wazuh/credentials", headers=H, json=creds).status_code == 200
    assert sorted(kv) == ["connectors/wazuh", f"customers/{b}/connectors/wazuh"]   # where it always was

    owners = db.execute(text("SELECT customer_id, shared FROM core.integrations WHERE name = 'wazuh' "
                             "ORDER BY customer_id")).all()
    assert [tuple(o) for o in owners] == [(a, False), (b, False)]


def test_a_customer_session_reads_the_shared_services_but_not_another_customers_sources(db):
    a, b = first_customer(db), make_customer(db)
    set_scope(db, None)
    integrations.row(db, "misp").enabled = False        # shared: stored once, with the first customer
    set_scope(db, a)
    integrations.row(db, "fortigate")
    db.commit()
    db.expunge_all()

    set_scope(db, b)
    misp = Integration.find(db, "misp")
    assert misp is not None and misp.shared and misp.customer_id == a
    assert integrations.enabled(db, "misp") is False
    assert Integration.find(db, "fortigate") is None
    assert integrations.vault_path(db, "misp") == "connectors/misp"
    assert integrations.vault_path(db, "fortigate") == f"customers/{b}/connectors/fortigate"
    set_scope(db, a)
    assert integrations.vault_path(db, "fortigate") == "connectors/fortigate"
    set_scope(db, None)
    assert integrations.vault_path(db, "fortigate") == "connectors/fortigate"
