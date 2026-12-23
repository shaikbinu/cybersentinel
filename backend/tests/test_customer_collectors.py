"""Multi-customer separation, the collectors: a connector takes each customer in turn, with that customer's own
credentials, addresses and status, and the server firewall and proxy allow what all of them need together."""

from datetime import UTC, datetime

from sqlalchemy import text

from cybersentinel import egress, integrations
from cybersentinel.connectors import lan
from cybersentinel.db import _sessionmaker, customer_scope, set_scope
from cybersentinel.models import EgressHost, Integration

from .conftest import first_customer, make_customer


def _give(db, customer: int, name: str, settings: dict) -> None:
    set_scope(db, customer)
    db.add(Integration(name=name, enabled=True, settings=settings, secret_fields=["api_token"]))
    db.commit()
    db.expunge_all()
    set_scope(db, None)


def _fortigates(db) -> tuple[int, int]:
    a, b = first_customer(db), make_customer(db)
    _give(db, a, "fortigate", {"address": "172.16.30.1:8443", "firewall_targets": [["172.16.30.1", 8443]]})
    _give(db, b, "fortigate", {"address": "172.16.40.1:8443", "firewall_targets": [["172.16.40.1", 8443]]})
    return a, b


def test_a_connector_takes_each_customer_in_turn_with_its_own_credentials(db, monkeypatch):
    a, b = _fortigates(db)
    make_customer(db, "third")                                   # has no FortiGate: nothing is read for it
    read: list[str] = []
    polled: list[tuple[int, str]] = []

    def read_kv(path):
        read.append(path)
        return {"api_token": path}

    def poll(s, creds):
        polled.append((s.execute(text("SELECT core.current_customer()")).scalar_one(), creds["api_token"]))
        return {"new_alerts": 0}

    monkeypatch.setattr("cybersentinel.vault.read_kv", read_kv)
    states: dict[int, dict] = {}
    for _ in range(2):                                           # the second round is not due yet
        for cid in integrations.customer_ids(db):
            with customer_scope(cid), _sessionmaker()() as s:
                lan.one_pass(s, "fortigate", states.setdefault(cid, lan.new_state()), poll, lambda s: (True, "", {}))

    theirs = f"customers/{b}/connectors/fortigate"
    assert read == ["connectors/fortigate", theirs]
    assert polled == [(a, "connectors/fortigate"), (b, theirs)]
    set_scope(db, None)
    status = db.execute(text("SELECT customer_id FROM core.connector_status WHERE name = 'fortigate' "
                             "AND last_success IS NOT NULL ORDER BY 1")).scalars().all()
    assert status == [a, b]                                      # each customer's card shows its own status


def test_the_firewall_allows_every_customers_addresses_and_each_card_shows_its_own(db, capsys):
    a, b = _fortigates(db)
    capsys.readouterr()
    assert egress.main(["lan-targets", "fortigate"]) == 0
    assert capsys.readouterr().out == "172.16.30.1 8443\n172.16.40.1 8443\n"
    db.execute(text("UPDATE core.integrations SET settings = settings - 'firewall_targets'"))
    db.commit()
    assert egress.main(["lan-applied", "fortigate", "172.16.30.1:8443", "172.16.40.1:8443"]) == 0
    rows = db.execute(text("SELECT customer_id, settings->'firewall_targets' FROM core.integrations "
                           "WHERE name = 'fortigate' ORDER BY 1")).all()
    assert [tuple(r) for r in rows] == [(a, [["172.16.30.1", 8443]]), (b, [["172.16.40.1", 8443]])]


def test_the_proxy_allows_every_customers_console_for_its_connector_only(db, capsys):
    a, b = first_customer(db), make_customer(db)
    now = datetime.now(UTC)
    for customer, host in ((a, "tenant-a.sentinelone.net"), (b, "tenant-b.sentinelone.net")):
        _give(db, customer, "sentinelone", {"console_url": f"https://{host}"})
        db.add(EgressHost(host=host, status="approved", requested_by="x", requested_at=now, decided_at=now))
    db.commit()
    capsys.readouterr()
    assert egress.main(["approved", "sentinelone"]) == 0
    assert sorted(capsys.readouterr().out.split()) == ["tenant-a.sentinelone.net", "tenant-b.sentinelone.net"]
    assert egress.main(["approved"]) == 0                        # the intel worker's list: neither console
    assert capsys.readouterr().out == ""
