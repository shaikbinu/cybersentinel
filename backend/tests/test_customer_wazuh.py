"""Multi-customer separation, Wazuh: a customer with its own Wazuh server has its address on its Integrations card,
its own credentials and certificates, and the firewall opens for that address; the first customer keeps the Wazuh
fixed at deployment."""

from sqlalchemy import text

from cybersentinel import egress, integrations
from cybersentinel.config import get_settings
from cybersentinel.connectors import wazuh
from cybersentinel.db import customer_scope, set_scope
from cybersentinel.models import AuditLog, Integration

from .conftest import H, first_customer, make_customer
from .test_ad import _next_code

THEIRS = "172.16.50.10"
CREDS = {"indexer_user": "ro", "indexer_password": "x" * 12, "indexer_fingerprint": "aa" * 32,
         "api_user": "ro", "api_password": "y" * 12, "api_fingerprint": "bb" * 32}


def _second_with_wazuh(db) -> tuple[int, int]:
    a, b = first_customer(db), make_customer(db)
    set_scope(db, b)
    db.add(Integration(name="wazuh", enabled=True, settings={"address": THEIRS}, secret_fields=sorted(CREDS)))
    db.commit()
    db.expunge_all()
    set_scope(db, None)
    return a, b


def test_each_customer_has_its_own_wazuh_server(db):
    a, b = _second_with_wazuh(db)
    c = make_customer(db, "third")
    s = get_settings()
    assert wazuh.target(db) == (s.wazuh_indexer_url, s.wazuh_api_url)        # no customer: as before
    set_scope(db, a)
    assert wazuh.target(db) == (s.wazuh_indexer_url, s.wazuh_api_url)        # the one fixed at deployment
    set_scope(db, b)
    assert wazuh.target(db) == (f"https://{THEIRS}:9200", f"https://{THEIRS}:55000")
    set_scope(db, c)
    assert wazuh.target(db) is None                                          # never somebody else's Wazuh
    set_scope(db, None)


def test_the_collector_takes_each_customer_in_turn(db, monkeypatch):
    a, b = _second_with_wazuh(db)
    make_customer(db, "third")                                               # no Wazuh of its own: passed over
    read: list[str] = []
    ran: list[tuple[str, str, str]] = []

    def read_kv(path):
        read.append(path)
        return dict(CREDS)

    monkeypatch.setattr(wazuh, "read_kv", read_kv)
    monkeypatch.setattr(wazuh, "run_once", lambda creds, agents=True: ran.append(wazuh._here()) or {"new_alerts": 0})
    states: dict[int, dict] = {}
    for cid in integrations.customer_ids(db):
        with customer_scope(cid):
            wazuh.turn(states.setdefault(cid, {"creds": None}))

    s = get_settings()
    theirs = f"customers/{b}/connectors/wazuh"
    assert read == ["connectors/wazuh", theirs]
    assert ran == [(s.wazuh_indexer_url, s.wazuh_api_url, "connectors/wazuh"),
                   (f"https://{THEIRS}:9200", f"https://{THEIRS}:55000", theirs)]
    assert sorted(states) == sorted(integrations.customer_ids(db)) and len(states) == 3


def test_the_firewall_opens_for_a_customers_wazuh_before_anything_is_sent(db, capsys, monkeypatch):
    a, b = _second_with_wazuh(db)
    capsys.readouterr()
    assert egress.main(["wazuh-ips"]) == 0
    assert capsys.readouterr().out == f"{THEIRS}\n"
    asked: list[str] = []

    def down(url, timeout=10):
        asked.append(url)
        raise OSError("down")

    monkeypatch.setattr(wazuh, "presented_fingerprint", down)
    with customer_scope(b):
        ok, msg, _ = wazuh.connection_test()
    assert not ok and "firewall is being updated" in msg and asked == []
    base = "172.16.30.170"
    assert egress.main(["wazuh-applied", base, THEIRS]) == 0
    assert egress.main(["wazuh-applied", base, THEIRS]) == 0                 # the same list again: nothing new
    applied = db.execute(text("SELECT customer_id, settings->'firewall_ips' FROM core.integrations "
                              "WHERE name = 'wazuh'")).all()
    assert [tuple(r) for r in applied] == [(b, [THEIRS])]
    assert db.query(AuditLog).filter(AuditLog.action == "firewall.wazuh_applied").count() == 1
    with customer_scope(b):
        ok, msg, _ = wazuh.connection_test()
    assert not ok and "not reachable" in msg and asked == [f"https://{THEIRS}:9200"]


def test_the_wazuh_address_is_private_and_needs_a_fresh_code(client, login_as, db):
    admin = login_as(["platform_admin"])
    url = "/api/v1/integrations/wazuh/settings"
    bad = client.put(url, headers=H, json={"values": {"address": "8.8.8.8"}, "code": _next_code(db, admin)})
    assert bad.status_code == 400
    port = client.put(url, headers=H, json={"values": {"address": f"{THEIRS}:9200"}, "code": _next_code(db, admin)})
    assert port.status_code == 400
    assert client.put(url, headers=H, json={"values": {"address": THEIRS}}).status_code == 401      # no code
    r = client.put(url, headers=H, json={"values": {"address": THEIRS}, "code": _next_code(db, admin)})
    assert r.status_code == 200 and r.json()["settings"]["address"] == THEIRS
    assert db.query(AuditLog).filter(AuditLog.action == "integration.address_changed",
                                     AuditLog.outcome == "success").count() == 1
