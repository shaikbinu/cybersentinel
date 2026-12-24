"""What the AI may look things up in belongs to the customer it comes from.

Step 0c part 3b of multi-customer separation. intel.knowledge_docs (runbooks) and intel.knowledge_chunks (the
indexed texts: closed incidents with their resolution and analyst notes, known exploited vulnerabilities, runbooks)
had no customer. The AI's knowledge search would have put one customer's incident history into another customer's
summary, answer or runbook draft.

Both tables get customer_id. Empty means shared by every customer: the known exploited vulnerabilities, and a
runbook that provider staff write while working for all customers. A row with a customer is that customer's own,
hidden from the others by the same kind of policy as every customer-owned table.

What exists so far: the runbooks were written for the first customer and from its incidents, so they become its
own. An indexed incident takes its incident's customer, an indexed runbook its runbook's. An indexed text whose
incident or runbook is gone is removed (the worker would remove it on its next pass anyway).

An AI draft covers one incident pattern, and there was one runbook per pattern for the whole installation. Now
there is one per pattern and customer: each customer gets a draft written from its own cases.

Revision ID: 0038
Revises: 0037
"""

from alembic import op

revision = "0038"
down_revision = "0037"
branch_labels = None
depends_on = None

CUR = "(SELECT core.current_customer())"
TABLES = ("knowledge_docs", "knowledge_chunks")


def upgrade() -> None:
    for table in TABLES:
        op.execute(f"ALTER TABLE intel.{table} ADD COLUMN customer_id integer REFERENCES core.customers (id)")
    op.execute("UPDATE intel.knowledge_docs SET customer_id = (SELECT min(id) FROM core.customers)")
    op.execute("""
        UPDATE intel.knowledge_chunks c SET customer_id = i.customer_id
          FROM events.incidents i WHERE c.source = 'incident' AND c.ref = i.id::text
    """)
    op.execute("""
        UPDATE intel.knowledge_chunks c SET customer_id = d.customer_id
          FROM intel.knowledge_docs d WHERE c.source = 'runbook' AND c.ref = d.id::text
    """)
    op.execute("DELETE FROM intel.knowledge_chunks WHERE source IN ('incident', 'runbook') AND customer_id IS NULL")
    op.execute("DROP INDEX intel.knowledge_docs_pattern")
    op.execute("CREATE UNIQUE INDEX knowledge_docs_pattern ON intel.knowledge_docs (pattern, customer_id) "
               "NULLS NOT DISTINCT WHERE pattern IS NOT NULL")
    for table in TABLES:
        op.execute(f"ALTER TABLE intel.{table} ALTER COLUMN customer_id SET DEFAULT core.current_customer()")
        op.execute(f"CREATE INDEX {table}_customer_idx ON intel.{table} (customer_id)")
        op.execute(f"ALTER TABLE intel.{table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE intel.{table} FORCE ROW LEVEL SECURITY")
        op.execute(f"CREATE POLICY customer_scope ON intel.{table} "
                   "USING (__CUR__ IS NULL OR customer_id IS NULL OR customer_id = __CUR__) "
                   "WITH CHECK (__CUR__ IS NULL OR customer_id = __CUR__)".replace("__CUR__", CUR))


def downgrade() -> None:
    op.execute("DROP INDEX intel.knowledge_docs_pattern")
    op.execute("""
        DELETE FROM intel.knowledge_docs d USING intel.knowledge_docs o
         WHERE d.pattern IS NOT NULL AND d.pattern = o.pattern AND d.id > o.id
    """)
    op.execute("CREATE UNIQUE INDEX knowledge_docs_pattern ON intel.knowledge_docs (pattern) WHERE pattern IS NOT NULL")
    for table in TABLES:
        op.execute(f"DROP POLICY IF EXISTS customer_scope ON intel.{table}")
        op.execute(f"ALTER TABLE intel.{table} NO FORCE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE intel.{table} DISABLE ROW LEVEL SECURITY")
        op.execute(f"DROP INDEX intel.{table}_customer_idx")
        op.execute(f"ALTER TABLE intel.{table} DROP COLUMN customer_id")
