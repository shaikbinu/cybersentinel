"""Noise policy: an "operational" category for routine system and application errors, and default entries for the
rules seen as noise on the first day of real data. Suppressed alerts are still stored and counted.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-04
"""
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE core.alert_suppressions DROP CONSTRAINT IF EXISTS alert_suppressions_category_check;
    ALTER TABLE core.alert_suppressions ADD CONSTRAINT alert_suppressions_category_check
        CHECK (category IN ('noise', 'agent_health', 'operational'));
    INSERT INTO core.alert_suppressions (rule_id, reason, category, created_by) VALUES
      ('60602', 'Windows application error event: routine operational error, not a security event', 'operational', 'system'),
      ('61110', 'Multiple Windows System error events: routine operational error, not a security event', 'operational', 'system'),
      ('5108', 'Host running out of memory: host health for the administrators, not a security event', 'agent_health', 'system');
    """)


def downgrade() -> None:
    op.execute("""
    DELETE FROM core.alert_suppressions WHERE category = 'operational' OR (rule_id = '5108' AND created_by = 'system');
    ALTER TABLE core.alert_suppressions DROP CONSTRAINT alert_suppressions_category_check;
    ALTER TABLE core.alert_suppressions ADD CONSTRAINT alert_suppressions_category_check
        CHECK (category IN ('noise', 'agent_health'));
    """)
