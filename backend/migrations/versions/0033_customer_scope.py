"""Customer scope: the database itself shows a scoped session only its own customer's rows.

A session says which customer it works for with the setting cs.customer_id (db.py sets it at the start of every
transaction of a signed-in request). On every customer-owned table a row-level security policy then hides the rows
of other customers and refuses to write a row for another customer. A session that has not set it works for the
whole platform and sees every row: the collectors, the migrations and provider staff who have not picked a customer.

- New rows take the session's customer; platform sessions still write for the first customer until collectors run
  once per customer.
- The audit log is the exception: a platform event (a failed sign-in of an unknown name, provider staff working
  across customers) has no customer and is visible to the platform only.
- A customer user belongs to exactly one customer (core.users.customer_id); provider staff to none.
- core.sessions.scope_customer_id is the customer a provider user has picked; empty means all customers.

FORCE is needed because the application role owns the tables, and owners skip policies otherwise. A superuser
always skips them, so database backups must keep running as the superuser.

Revision ID: 0033
Revises: 0032
"""
from alembic import op

revision = "0033"
down_revision = "0032"
branch_labels = None
depends_on = None

# Both loops below go over every table that carries customer_id at this point: exactly the tables 0032 marked as
# customer-owned. core.users gets its own customer_id afterwards and is not one of them.


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION core.current_customer() RETURNS integer LANGUAGE sql STABLE
        AS $$ SELECT NULLIF(current_setting('cs.customer_id', true), '')::integer $$
    """)
    op.execute("""
        DO $$
        DECLARE t record; first_id integer;
        BEGIN
            SELECT min(id) INTO first_id FROM core.customers;
            FOR t IN
                SELECT n.nspname AS s, c.relname AS r
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'customer_id' AND NOT a.attisdropped
                WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
            LOOP
                EXECUTE format('ALTER TABLE %I.%I ALTER COLUMN customer_id '
                               'SET DEFAULT COALESCE(core.current_customer(), %s)', t.s, t.r, first_id);
                EXECUTE format('ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY', t.s, t.r);
                EXECUTE format('ALTER TABLE %I.%I FORCE ROW LEVEL SECURITY', t.s, t.r);
                EXECUTE format('CREATE POLICY customer_scope ON %I.%I '
                               'USING ((SELECT core.current_customer()) IS NULL '
                               '       OR customer_id = (SELECT core.current_customer())) '
                               'WITH CHECK ((SELECT core.current_customer()) IS NULL '
                               '       OR customer_id = (SELECT core.current_customer()))', t.s, t.r);
            END LOOP;
        END $$
    """)
    op.execute("ALTER TABLE audit.audit_log ALTER COLUMN customer_id DROP NOT NULL")
    op.execute("ALTER TABLE audit.audit_log ALTER COLUMN customer_id SET DEFAULT core.current_customer()")

    op.execute("ALTER TABLE core.users ADD COLUMN customer_id integer REFERENCES core.customers (id)")
    op.execute("UPDATE core.users SET customer_id = (SELECT min(id) FROM core.customers) WHERE org = 'customer'")
    op.execute("ALTER TABLE core.users ADD CONSTRAINT users_customer_matches_org "
               "CHECK ((org = 'customer') = (customer_id IS NOT NULL))")
    op.execute("ALTER TABLE core.sessions ADD COLUMN scope_customer_id integer REFERENCES core.customers (id)")


def downgrade() -> None:
    # The audit log keeps its platform rows (no customer), so its column stays nullable.
    op.execute("ALTER TABLE core.sessions DROP COLUMN IF EXISTS scope_customer_id")
    op.execute("ALTER TABLE core.users DROP CONSTRAINT IF EXISTS users_customer_matches_org")
    op.execute("ALTER TABLE core.users DROP COLUMN IF EXISTS customer_id")
    op.execute("""
        DO $$
        DECLARE t record; first_id integer;
        BEGIN
            SELECT min(id) INTO first_id FROM core.customers;
            FOR t IN
                SELECT n.nspname AS s, c.relname AS r
                FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                JOIN pg_attribute a ON a.attrelid = c.oid AND a.attname = 'customer_id' AND NOT a.attisdropped
                WHERE c.relkind IN ('r', 'p') AND NOT c.relispartition
            LOOP
                EXECUTE format('DROP POLICY IF EXISTS customer_scope ON %I.%I', t.s, t.r);
                EXECUTE format('ALTER TABLE %I.%I NO FORCE ROW LEVEL SECURITY', t.s, t.r);
                EXECUTE format('ALTER TABLE %I.%I DISABLE ROW LEVEL SECURITY', t.s, t.r);
                EXECUTE format('ALTER TABLE %I.%I ALTER COLUMN customer_id SET DEFAULT %s', t.s, t.r, first_id);
            END LOOP;
        END $$
    """)
    op.execute("DROP FUNCTION IF EXISTS core.current_customer()")
