"""Multi-customer separation, the intel worker: feeds and reputation lookups are shared and handled once; a
customer's own checks (email DNS here) run for that customer with its own domains, credentials and status."""

from sqlalchemy import text

from cybersentinel import emailsec, feeds, providers, sources, vault
from cybersentinel.db import _sessionmaker, customer_scope, set_scope
from cybersentinel.models import EgressHost, FeedStatus, Integration

from .conftest import first_customer, make_customer

STATUS = "SELECT customer_id, items_total, last_error FROM intel.feed_status WHERE source = :s ORDER BY customer_id"


def _give(db, customer: int, name: str, settings: dict, secrets: list[str] | None = None) -> None:
    set_scope(db, customer)
    db.add(Integration(name=name, template=name, enabled=True, settings=settings, secret_fields=secrets or []))
    db.commit()
    db.expunge_all()
    set_scope(db, None)


def _two_mail_checks(db) -> tuple[int, int]:
    a, b = first_customer(db), make_customer(db)
    _give(db, a, "email_dns", {"domains": "ours.example"})
    _give(db, b, "email_dns", {"domains": "theirs.example"})
    # a shared feed, switched off: it is the platform round's business only, and nothing is fetched for it here
    db.add(Integration(name="feed-1", template="feed", shared=True, enabled=False, settings={}, secret_fields=[]))
    db.add(EgressHost(host="cloudflare-dns.com", status="approved", requested_by="test"))
    db.commit()
    return a, b


def test_each_customers_own_checks_run_with_its_own_domains(db, monkeypatch):
    a, b = _two_mail_checks(db)
    make_customer(db, "third")                                   # nothing added: nothing runs for it
    checked: list[str] = []

    def check_domain(domain, http=None):
        checked.append(domain)
        return {"domain": domain, "grade": "A", "checks": {}}

    monkeypatch.setattr(emailsec, "check_domain", check_domain)
    last: dict = {}
    feeds._added_round(last)
    feeds._added_round(last)                                     # nothing is due the second time
    assert checked == ["ours.example", "theirs.example"]
    assert {k: sorted(v) for k, v in last.items() if v} == {a: ["email_dns"], b: ["email_dns"]}

    found = db.execute(text("SELECT customer_id, detail->'domains'->0->>'domain' FROM core.connector_status "
                            "WHERE name = 'email_dns' ORDER BY customer_id")).all()
    assert [tuple(r) for r in found] == sorted([(a, "ours.example"), (b, "theirs.example")])
    rows = db.execute(text(STATUS), {"s": "email_dns"}).all()
    assert [tuple(r) for r in rows] == sorted([(a, 1, None), (b, 1, None)])

    assert [r.name for r in sources.mine(db, True)] == ["feed-1"]          # the platform round: shared ones only
    set_scope(db, b)
    assert [r.name for r in sources.mine(db, False)] == ["email_dns"]      # a customer's round: its own only
    assert FeedStatus.find(db, "email_dns").customer_id == b
    assert db.execute(text("SELECT count(*) FROM intel.feed_status")).scalar_one() == 1   # never the other's row
    set_scope(db, None)


def test_one_customers_failure_does_not_stop_the_next(db, monkeypatch):
    a, b = _two_mail_checks(db)

    def check_domain(domain, http=None):
        if domain == "ours.example":
            raise providers.ServiceError("DNS did not answer")
        return {"domain": domain, "grade": "B", "checks": {}}

    monkeypatch.setattr(emailsec, "check_domain", check_domain)
    feeds._added_round({})
    rows = {r[0]: (r[1], r[2]) for r in db.execute(text(STATUS), {"s": "email_dns"}).all()}
    assert rows[b] == (1, None)
    assert "DNS did not answer" in rows[a][1]


def test_credentials_come_from_each_customers_own_place(db, monkeypatch):
    a, b = first_customer(db), make_customer(db)
    _give(db, a, "hibp", {"domains": "ours.example"}, ["api_key"])
    _give(db, b, "hibp", {"domains": "theirs.example"}, ["api_key"])
    monkeypatch.setattr(sources, "_creds_cache", {})
    monkeypatch.setattr(vault, "read_kv", lambda path: {"api_key": path})
    got = {}
    for cid in (a, b, a):                                        # the cache never hands one customer's key to another
        with customer_scope(cid), _sessionmaker()() as s:
            got[cid] = sources.creds(s, "hibp")["api_key"]
    assert got == {a: "connectors/hibp", b: f"customers/{b}/connectors/hibp"}


def test_status_of_shared_feeds_is_for_everyone_and_of_own_sources_for_one(db):
    a, b = first_customer(db), make_customer(db)
    feeds._status(db, "nvd", success=True, count=2)
    feeds._status(db, "nvd", success=True, count=3)              # the platform's row is updated, not doubled
    feeds._status(db, "teams-1", success=False, error="refused", customer=b)   # a platform round, for its owner
    db.commit()
    assert [tuple(r) for r in db.execute(text(STATUS), {"s": "nvd"}).all()] == [(None, 3, None)]

    set_scope(db, b)
    assert FeedStatus.find(db, "nvd").items_total == 3
    assert FeedStatus.find(db, "teams-1").last_error == "refused"
    feeds._status(db, "wazuh_vulns", success=True, count=5)      # its own vulnerability import
    db.commit()
    set_scope(db, a)
    assert FeedStatus.find(db, "nvd").items_total == 3
    assert FeedStatus.find(db, "teams-1") is None and FeedStatus.find(db, "wazuh_vulns") is None
    set_scope(db, None)
