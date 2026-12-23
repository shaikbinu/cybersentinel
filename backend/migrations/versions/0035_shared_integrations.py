"""Integrations that every customer shares.

Step 0c part 2b of multi-customer separation. Most integrations belong to one customer: its Wazuh, its firewall,
its Microsoft 365 tenant. A few are services the platform runs once for everybody: the MISP on this server, the
public indicator and vulnerability feeds, and the reputation lookups that use the platform's own API keys. Their
rows are marked shared, and a session that works for one customer may see them (its incidents use those lookups)
although they are stored with the first customer.

Revision ID: 0035
Revises: 0034
"""

from alembic import op

revision = "0035"
down_revision = "0034"
branch_labels = None
depends_on = None

OWN = "(SELECT core.current_customer()) IS NULL OR customer_id = (SELECT core.current_customer())"
POLICY = "CREATE POLICY customer_scope ON core.integrations USING (__RULE__) WITH CHECK (__RULE__)"


def _policy(rule: str) -> None:
    op.execute("DROP POLICY IF EXISTS customer_scope ON core.integrations")
    op.execute(POLICY.replace("__RULE__", rule))


def upgrade() -> None:
    op.execute("ALTER TABLE core.integrations ADD COLUMN shared boolean NOT NULL DEFAULT false")
    # The kinds integrations.SHARED lists at this revision. Added ones carry the kind in template, built-in ones
    # in name.
    op.execute("""
        UPDATE core.integrations SET shared = true
         WHERE COALESCE(template, name) IN ('misp', 'indicator_feeds', 'public_feeds', 'virustotal', 'otx',
                                            'abuseipdb', 'abusech', 'feed', 'advisory_feed')
    """)
    _policy("shared OR " + OWN)


def downgrade() -> None:
    _policy(OWN)
    op.execute("ALTER TABLE core.integrations DROP COLUMN shared")
