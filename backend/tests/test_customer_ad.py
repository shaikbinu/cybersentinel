"""Multi-customer separation, Active Directory: the collector takes each customer in turn with that customer's own
domain controllers and service account, and the server firewall allows the controllers of all of them together."""

from datetime import UTC, datetime

from sqlalchemy import text

from cybersentinel import egress, integrations
from cybersentinel.connectors import ad
from cybersentinel.db import customer_scope, set_scope
from cybersentinel.models import Integration

from .conftest import first_customer, make_customer

OURS, THEIRS = ["172.16.30.20", "172.16.30.40"], ["172.16.50.20"]


def _give(db, customer: int, dcs: list[str], domain: str) -> None:
    set_scope(db, customer)
    db.add(Integration(name=ad.NAME, enabled=True, settings={"dcs": ", ".join(dcs), "domain": domain},
                       secret_fields=["bind_user", "bind_password"]))
    db.commit()
    db.expunge_all()
    set_scope(db, None)


def _two_domains(db) -> tuple[int, int]:
    a, b = first_customer(db), make_customer(db)
    _give(db, a, OURS, "corp.example")
    _give(db, b, THEIRS, "other.example")
    return a, b


def test_the_collector_takes_each_customer_in_turn(db, monkeypatch):
    a, b = _two_domains(db)
    make_customer(db, "third")                                   # no Active Directory: nothing is read or run for it
    read: list[str] = []
    ran: list[tuple[list[str], str, str]] = []

    def read_kv(path):
        read.append(path)
        return {"bind_user": path, "bind_password": "x" * 12}

    def run_assessment(session, a, cfg, creds):
        ran.append((cfg["dcs"], cfg["domain"], creds["bind_user"]))
        a.status, a.finished_at, a.score = "done", datetime.now(UTC), 80
        session.commit()
        return a

    monkeypatch.setattr(ad, "read_kv", read_kv)
    monkeypatch.setattr(ad, "run_assessment", run_assessment)
    states: dict[int, dict] = {}
    for _ in range(2):                                           # the second round finds nothing due
        for cid in integrations.customer_ids(db):
            with customer_scope(cid):
                ad.turn(states.setdefault(cid, {"creds": None}))

    theirs = f"customers/{b}/connectors/{ad.NAME}"
    assert read == [f"connectors/{ad.NAME}", theirs]
    assert ran == [(OURS, "corp.example", f"connectors/{ad.NAME}"), (THEIRS, "other.example", theirs)]
    runs = db.execute(text("SELECT customer_id, count(*) FROM ad.assessments GROUP BY 1 ORDER BY 1")).all()
    assert [tuple(r) for r in runs] == sorted([(a, 1), (b, 1)])


def test_a_missing_service_account_fails_only_that_customers_run(db, monkeypatch):
    a, b = _two_domains(db)
    ran: list[str] = []

    def read_kv(path):
        if path.startswith("customers/"):
            raise ad.VaultError("no secret at this path")
        return {"bind_user": "svc@corp.example", "bind_password": "x" * 12}

    def run_assessment(session, a, cfg, creds):
        ran.append(cfg["domain"])
        a.status, a.finished_at = "done", datetime.now(UTC)
        session.commit()
        return a

    monkeypatch.setattr(ad, "read_kv", read_kv)
    monkeypatch.setattr(ad, "run_assessment", run_assessment)
    for cid in sorted(integrations.customer_ids(db), reverse=True):          # the failing one first
        with customer_scope(cid):
            ad.turn({"creds": None})
    assert ran == ["corp.example"]
    runs = db.execute(text("SELECT customer_id, status FROM ad.assessments ORDER BY customer_id")).all()
    assert [tuple(r) for r in runs] == sorted([(a, "done"), (b, "failed")])


def test_the_firewall_allows_every_customers_controllers(db, capsys):
    a, b = _two_domains(db)
    c = make_customer(db, "third")
    capsys.readouterr()
    assert egress.main(["ad-dcs"]) == 0
    assert capsys.readouterr().out.split() == OURS + THEIRS
    assert egress.main(["ad-applied", *OURS, *THEIRS]) == 0
    applied = db.execute(text("SELECT customer_id, settings->'firewall_dcs' FROM core.integrations "
                              "WHERE name = 'active_directory' ORDER BY customer_id")).all()
    assert [tuple(r) for r in applied] == sorted([(a, OURS), (b, THEIRS)])   # own controllers only; none for the third
    assert c not in [r[0] for r in applied]
    with customer_scope(b):
        assert ad.allowed_dcs() == THEIRS
        ok, msg, _ = ad.connection_test({"dcs": OURS, "protocol": "ldaps", "domain": "corp.example"})
    assert not ok and "firewall is being updated" in msg                     # another customer's controllers
