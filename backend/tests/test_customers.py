"""Multi-customer separation, the layout: the customers table and a customer id on every customer-owned table."""

from sqlalchemy import text

from .conftest import first_customer

# Shared by every customer: people, roles and sessions, the egress allow list.
PLATFORM = {"users", "user_roles", "roles", "permissions", "role_permissions", "sessions", "egress_hosts",
            "customers"}

TABLES = """
    SELECT n.nspname, c.relname,
           EXISTS (SELECT 1 FROM pg_attribute a
                   WHERE a.attrelid = c.oid AND a.attname = 'customer_id' AND NOT a.attisdropped),
           c.relrowsecurity AND c.relforcerowsecurity,
           (SELECT count(*) FROM pg_policy p WHERE p.polrelid = c.oid)
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
      AND n.nspname NOT IN ('pg_catalog', 'information_schema', 'public') AND n.nspname !~ '^pg_'
"""


# Reference data in the intel schema is shared. The exception is the last-run status of a source: a shared feed's
# row has no customer and everybody reads it, a customer's own source's row is that customer's alone. A setting
# works the same way: the platform's value is the default for everybody, a customer's own value is its alone.
# So does what the AI looks things up in: a customer's incidents and runbooks are its own, the rest is shared.
MIXED = {("intel", "feed_status"), ("core", "settings"), ("intel", "knowledge_docs"),
         ("intel", "knowledge_chunks")}


def _owned(schema: str, table: str) -> bool:
    return (schema, table) in MIXED or (schema != "intel" and not (schema == "core" and table in PLATFORM))


def test_the_installation_starts_with_one_customer(db):
    rows = db.execute(text("SELECT id, slug, active FROM core.customers")).all()
    assert [(r.slug, r.active) for r in rows] == [("first", True)]
    assert rows[0].id == first_customer(db)


def test_customer_owned_tables_carry_the_customer_and_shared_ones_do_not(db):
    rows = db.execute(text(TABLES)).all()
    assert len(rows) > 20
    for schema, table, has, _, _ in rows:
        # core.users is shared, but a customer user points at the one customer they belong to
        assert has == (_owned(schema, table) or (schema, table) == ("core", "users")), f"{schema}.{table}"
    owned = {f"{s}.{t}" for s, t, *_ in rows if _owned(s, t)}
    assert {"events.alerts", "events.incidents", "assets.endpoints", "core.integrations",
            "audit.audit_log"} <= owned


def test_the_database_enforces_the_scope_on_every_customer_owned_table_and_on_no_other(db):
    """A table added later without a policy would be readable by every customer: this is the test that fails."""
    for schema, table, _, enforced, policies in db.execute(text(TABLES)).all():
        if _owned(schema, table):
            assert enforced and policies == 1, f"{schema}.{table} has no customer policy"
        else:
            assert not enforced and policies == 0, f"{schema}.{table}"


def test_new_rows_take_the_session_customer(db):
    cols = db.execute(text("SELECT table_schema, table_name, is_nullable, column_default "
                           "FROM information_schema.columns WHERE column_name = 'customer_id'")).all()
    assert cols
    for schema, table, nullable, default in cols:
        if (schema, table) == ("core", "users"):
            assert (nullable, default) == ("YES", None)
        elif (schema, table) in {("audit", "audit_log"), *MIXED}:   # a platform event or shared feed has no customer
            assert nullable == "YES" and default == "core.current_customer()"
        else:
            assert nullable == "NO" and "core.current_customer()" in default, f"{schema}.{table}"


def test_audit_rows_belong_to_the_customer_of_the_user_or_to_the_platform(db, client, login_as):
    login_as(["platform_admin"])
    assert db.execute(text("SELECT DISTINCT customer_id FROM audit.audit_log")).scalars().all() == [None]
    login_as(["customer_viewer"])
    got = db.execute(text("SELECT DISTINCT customer_id FROM audit.audit_log WHERE customer_id IS NOT NULL"))
    assert got.scalars().all() == [first_customer(db)]
    assert db.execute(text("SELECT count(*) FROM audit.audit_log WHERE customer_id IS NOT NULL")).scalar_one() == 2
