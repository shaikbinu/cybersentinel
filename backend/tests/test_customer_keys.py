"""Multi-customer separation, the keys: two customers can hold the same natural key (the same tool, the same agent
id, the same alert id), and one customer still cannot hold it twice."""

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from cybersentinel.db import set_scope

from .conftest import first_customer, make_customer

UNIQUE_KEYS = """
    SELECT n.nspname || '.' || c.relname,
           ARRAY(SELECT a.attname::text
                 FROM unnest(x.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                 JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = k.attnum
                 ORDER BY k.ord)
    FROM pg_index x
    JOIN pg_class c ON c.oid = x.indrelid
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE x.indisunique
      AND EXISTS (SELECT 1 FROM pg_attribute a
                  WHERE a.attrelid = c.oid AND a.attname = 'customer_id' AND NOT a.attisdropped)
"""

# Keys that are unique across the whole platform on purpose.
PLATFORM_WIDE = {
    ("core.users", ("username",)),                               # one sign-in name per person, whoever they work for
    ("audit.audit_log", ("hash",)),                              # one chain for the installation
    ("events.incident_alerts", ("incident_id", "alert_id")),     # generated ids on both sides
    ("events.incident_alerts", ("alert_id",)),
    ("core.notifications", ("channel", "event", "incident_id")),  # the incident id already says whose it is
    ("intel.knowledge_chunks", ("source", "ref", "chunk_no")),   # ref is an incident or runbook id, or a CVE
    ("events.incident_evidence", ("incident_id", "collector", "ref")),   # the incident id already says whose it is
    ("events.incident_evidence_runs", ("incident_id", "collector")),
}

STATUS = text("INSERT INTO core.connector_status (name, last_error) VALUES ('wazuh', :e) "
              "ON CONFLICT (name, customer_id) DO UPDATE SET last_error = excluded.last_error")


def test_every_natural_key_on_a_customer_owned_table_includes_the_customer(db):
    """A table added later with a key that leaves the customer out would let two customers collide: this fails."""
    keys = db.execute(text(UNIQUE_KEYS)).all()
    assert len(keys) > 20
    for table, cols in keys:
        cols = tuple(cols)
        assert "customer_id" in cols or cols == ("id",) or (table, cols) in PLATFORM_WIDE, f"{table} {cols}"
    with_customer = {table for table, cols in keys if "customer_id" in cols}
    assert with_customer == {"events.alerts", "events.m365_signin_seen", "events.exposed_accounts",
                             "events.darkweb_records", "assets.endpoints", "assets.ad_computers",
                             "assets.vulnerabilities", "core.connector_status", "core.integrations",
                             "intel.feed_status", "core.settings", "intel.knowledge_docs"}


def test_two_customers_keep_their_own_row_under_the_same_key(db):
    a, b = first_customer(db), make_customer(db)
    set_scope(db, a)
    db.execute(STATUS, {"e": "first try"})
    db.execute(STATUS, {"e": "from A"})          # the same customer again: its row is updated, not doubled
    set_scope(db, b)
    db.execute(STATUS, {"e": "from B"})          # the other customer: a row of its own, and no error
    db.commit()
    set_scope(db, None)
    rows = db.execute(text("SELECT customer_id, last_error FROM core.connector_status WHERE name = 'wazuh'")).all()
    assert dict(rows) == {a: "from A", b: "from B"}
    set_scope(db, a)
    assert db.execute(text("SELECT last_error FROM core.connector_status")).scalars().all() == ["from A"]
    set_scope(db, None)
    db.execute(text("DELETE FROM core.connector_status"))
    db.commit()


def test_one_customer_cannot_hold_the_same_key_twice(db):
    set_scope(db, first_customer(db))
    db.execute(text("INSERT INTO core.connector_status (name) VALUES ('wazuh')"))
    with pytest.raises(IntegrityError):
        db.execute(text("INSERT INTO core.connector_status (name) VALUES ('wazuh')"))
    db.rollback()
    set_scope(db, None)
