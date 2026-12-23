"""Multi-customer separation, the names: when two customers both have "the wazuh integration", a lookup by name
gives each its own, and a session that works for the whole platform gets an answer instead of an error."""

from sqlalchemy import text

from cybersentinel.db import set_scope
from cybersentinel.models import ConnectorStatus, Integration

from .conftest import first_customer, make_customer


def _both_have_wazuh(db) -> tuple[int, int]:
    a, b = first_customer(db), make_customer(db)
    for customer, label in ((a, "A"), (b, "B")):
        set_scope(db, customer)
        db.add(Integration(name="wazuh", label=label))
        db.add(ConnectorStatus(name="wazuh", last_error=label))
        db.commit()
        db.expunge_all()
    set_scope(db, None)
    return a, b


def _remove(db) -> None:
    set_scope(db, None)
    db.expunge_all()
    db.execute(text("DELETE FROM core.integrations WHERE name = 'wazuh'"))
    db.execute(text("DELETE FROM core.connector_status WHERE name = 'wazuh'"))
    db.commit()


def test_a_lookup_by_name_gives_each_customer_its_own_row(db):
    a, b = _both_have_wazuh(db)
    try:
        assert db.execute(text("SELECT count(*) FROM core.integrations WHERE name = 'wazuh'")).scalar_one() == 2
        set_scope(db, a)
        found = Integration.find(db, "wazuh")
        assert (found.label, found.customer_id) == ("A", a)
        assert ConnectorStatus.find(db, "wazuh").last_error == "A"
        set_scope(db, b)                                   # the same session, now for the other customer
        found = Integration.find(db, "wazuh")
        assert (found.label, found.customer_id) == ("B", b)
        assert ConnectorStatus.find(db, "wazuh").last_error == "B"
        set_scope(db, None)                                # the whole platform: the first customer's, not an error
        assert Integration.find(db, "wazuh").customer_id == a
        assert ConnectorStatus.find(db, "wazuh").customer_id == a
        assert Integration.find(db, "no-such-thing") is None
    finally:
        _remove(db)


def test_pages_that_look_integrations_up_by_name_still_answer_for_the_whole_platform(db, client, login_as):
    _both_have_wazuh(db)
    try:
        login_as(["platform_admin"])
        r = client.get("/api/v1/integrations")
        assert r.status_code == 200, r.text
    finally:
        _remove(db)
