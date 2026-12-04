"""Alert suppressions (noise control). Suppressed alerts are still stored and counted; they are left out of the
SOC alert views and, from module 3, out of incident creation. Defaults: Wazuh agent self-health rules.

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-04
"""
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE core.alert_suppressions (
        id          bigserial PRIMARY KEY,
        source      varchar(32) NOT NULL DEFAULT 'wazuh',
        rule_id     varchar(32),
        agent_name  varchar(128),
        rule_group  varchar(64),
        reason      varchar(300) NOT NULL,
        category    varchar(32) NOT NULL DEFAULT 'noise' CHECK (category IN ('noise', 'agent_health')),
        created_by  varchar(64) NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        CHECK (rule_id IS NOT NULL OR agent_name IS NOT NULL OR rule_group IS NOT NULL)
    );
    INSERT INTO core.alert_suppressions (rule_id, reason, category, created_by) VALUES
      ('202', 'Wazuh agent event queue 90% full: agent health, not a security event', 'agent_health', 'system'),
      ('203', 'Wazuh agent event queue full: agent health, not a security event', 'agent_health', 'system'),
      ('204', 'Wazuh agent event queue flooded: agent health, not a security event', 'agent_health', 'system');
    """)


def downgrade() -> None:
    op.execute("DROP TABLE core.alert_suppressions")
