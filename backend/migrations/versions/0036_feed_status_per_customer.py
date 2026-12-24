"""The last-run status of a source belongs to the customer the source belongs to.

Step 0c part 2f of multi-customer separation. intel.feed_status held one row per source name for everybody. That
is right for the feeds every customer shares, but two customers can each have a breach check, an email DNS check,
an attack surface check or a cloud account with the same name, and each has its own vulnerability import: one
would overwrite the other's status, and each would be shown the other's last error.

The table gets customer_id. Empty means the platform: the shared feeds, which every session may read. A row with
a customer is that customer's own, hidden from the others by the same kind of policy as every customer-owned
table. A session that works for one customer writes its own rows by default; a platform session writes platform
rows unless it names the customer.

Revision ID: 0036
Revises: 0035
"""

from alembic import op

revision = "0036"
down_revision = "0035"
branch_labels = None
depends_on = None

CUR = "(SELECT core.current_customer())"


def upgrade() -> None:
    op.execute("ALTER TABLE intel.feed_status ADD COLUMN customer_id integer REFERENCES core.customers (id)")
    # What exists so far was collected for the first customer, except the feeds the platform runs for everybody:
    # the built-in ones by their source name, the added ones by the name of their shared integration.
    op.execute("""
        UPDATE intel.feed_status SET customer_id = (SELECT min(id) FROM core.customers)
         WHERE source NOT IN ('cisa_kev', 'nvd', 'feodo', 'spamhaus_drop', 'misp')
           AND source NOT IN (SELECT name FROM core.integrations WHERE shared)
    """)
    op.execute("ALTER TABLE intel.feed_status ALTER COLUMN customer_id SET DEFAULT core.current_customer()")
    op.execute("ALTER TABLE intel.feed_status DROP CONSTRAINT feed_status_pkey")
    # NULLS NOT DISTINCT: one platform row per source, too
    op.execute("CREATE UNIQUE INDEX feed_status_source_customer_key ON intel.feed_status (source, customer_id) "
               "NULLS NOT DISTINCT")
    op.execute("ALTER TABLE intel.feed_status ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE intel.feed_status FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY customer_scope ON intel.feed_status "
               "USING (__CUR__ IS NULL OR customer_id IS NULL OR customer_id = __CUR__) "
               "WITH CHECK (__CUR__ IS NULL OR customer_id = __CUR__)".replace("__CUR__", CUR))


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS customer_scope ON intel.feed_status")
    op.execute("ALTER TABLE intel.feed_status NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE intel.feed_status DISABLE ROW LEVEL SECURITY")
    # One row per source again: the platform's or the earliest customer's is kept.
    op.execute("""
        DELETE FROM intel.feed_status a USING intel.feed_status b
         WHERE a.source = b.source AND COALESCE(a.customer_id, 0) > COALESCE(b.customer_id, 0)
    """)
    op.execute("DROP INDEX intel.feed_status_source_customer_key")
    op.execute("ALTER TABLE intel.feed_status DROP COLUMN customer_id")
    op.execute("ALTER TABLE intel.feed_status ADD PRIMARY KEY (source)")
