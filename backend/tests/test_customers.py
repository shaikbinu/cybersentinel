"""Step 0a of multi-customer separation: the customers table and a customer id on every customer-owned table."""

from sqlalchemy import text

# Shared by every customer: people, roles and sessions, platform settings, the egress allow list.
PLATFORM = {"users", "user_roles", "roles", "permissions", "role_permissions", "sessions", "settings",
            "egress_hosts", "customers"}

TABLES = """
    SELECT n.nspname, c.relname,
           EXISTS (SELECT 1 FROM pg_attribute a
                   WHERE a.attrelid = c.oid AND a.attname = 'customer_id' AND NOT a.attisdropped)
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
      AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'public') AND n.nspname !~ '^pg_'
"""


def _first(db) -> int:
    rows = db.execute(text("SELECT id, slug, active FROM core.customers")).all()
    assert [(r.slug, r.active) for r in rows] == [("first", True)]
    return rows[0].id


def test_the_installation_starts_with_one_customer(db):
    assert _first(db) >= 1


def test_customer_owned_tables_carry_the_customer_and_shared_ones_do_not(db):
    rows = db.execute(text(TABLES)).all()
    assert len(rows) > 20
    for schema, table, has in rows:
        owned = schema != "intel" and not (schema == "core" and table in PLATFORM)
        assert has == owned, f"{schema}.{table}"
    owned = {f"{s}.{t}" for s, t, has in rows if has}
    assert {"events.alerts", "events.incidents", "assets.endpoints", "core.integrations",
            "audit.audit_log"} <= owned


def test_every_row_belongs_to_the_first_customer_by_default(db):
    first = _first(db)
    cols = db.execute(text("SELECT table_schema, table_name, is_nullable, column_default "
                           "FROM information_schema.columns WHERE column_name = 'customer_id'")).all()
    assert cols
    for schema, table, nullable, default in cols:
        assert (nullable, default) == ("NO", str(first)), f"{schema}.{table}"


def test_a_row_written_by_the_application_gets_the_customer(db, login_as):
    login_as(["platform_admin"])
    got = db.execute(text("SELECT DISTINCT customer_id FROM audit.audit_log")).scalars().all()
    assert got == [_first(db)]
