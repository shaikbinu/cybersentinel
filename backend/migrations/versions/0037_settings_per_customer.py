"""A setting can belong to one customer.

Step 0c part 3a of multi-customer separation. core.settings held one row per key for everybody: the organisation's
name and working hours, the escalation policy, what the platform health check already announced, and the Sysmon
coverage the Wazuh connector measured. With two customers each of these would be one customer's value shown to,
and overwritten by, the other.

The table gets customer_id. Empty means the platform: the value every customer without its own follows, which
every session may read. A row with a customer is that customer's own, hidden from the others by the same kind of
policy as every customer-owned table. A session that works for one customer writes its own rows; a platform
session writes the platform's.

What exists so far was the first customer's, except the escalation policy: it stays the platform's, so a new
customer starts with the same timers until it sets its own.

Revision ID: 0037
Revises: 0036
"""

from alembic import op

revision = "0037"
down_revision = "0036"
branch_labels = None
depends_on = None

CUR = "(SELECT core.current_customer())"


def upgrade() -> None:
    op.execute("ALTER TABLE core.settings ADD COLUMN customer_id integer REFERENCES core.customers (id)")
    op.execute("""
        UPDATE core.settings SET customer_id = (SELECT min(id) FROM core.customers)
         WHERE key <> 'escalation'
    """)
    op.execute("ALTER TABLE core.settings ALTER COLUMN customer_id SET DEFAULT core.current_customer()")
    op.execute("ALTER TABLE core.settings DROP CONSTRAINT settings_pkey")
    # NULLS NOT DISTINCT: one platform row per key, too
    op.execute("CREATE UNIQUE INDEX settings_key_customer_key ON core.settings (key, customer_id) "
               "NULLS NOT DISTINCT")
    op.execute("ALTER TABLE core.settings ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE core.settings FORCE ROW LEVEL SECURITY")
    op.execute("CREATE POLICY customer_scope ON core.settings "
               "USING (__CUR__ IS NULL OR customer_id IS NULL OR customer_id = __CUR__) "
               "WITH CHECK (__CUR__ IS NULL OR customer_id = __CUR__)".replace("__CUR__", CUR))


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS customer_scope ON core.settings")
    op.execute("ALTER TABLE core.settings NO FORCE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE core.settings DISABLE ROW LEVEL SECURITY")
    # One row per key again: the platform's or the earliest customer's is kept.
    op.execute("""
        DELETE FROM core.settings a USING core.settings b
         WHERE a.key = b.key AND COALESCE(a.customer_id, 0) > COALESCE(b.customer_id, 0)
    """)
    op.execute("DROP INDEX core.settings_key_customer_key")
    op.execute("ALTER TABLE core.settings DROP COLUMN customer_id")
    op.execute("ALTER TABLE core.settings ADD PRIMARY KEY (key)")
