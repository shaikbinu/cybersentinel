"""Incident verdicts (deterministic: rules, correlation across sources, reputation) and the "Needs action" queue:
incidents judged expected or benign are handled automatically, with the reason, and can be moved back.

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-07
"""
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE events.incidents
            ADD COLUMN verdict varchar(24),
            ADD COLUMN verdict_confidence integer,
            ADD COLUMN verdict_reason varchar(1000),
            ADD COLUMN verdict_action varchar(1000),
            ADD COLUMN verdict_evidence jsonb NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN verdict_at timestamptz,
            ADD COLUMN handled_auto boolean NOT NULL DEFAULT false,
            ADD COLUMN handled_reason varchar(500),
            ADD COLUMN handled_override boolean NOT NULL DEFAULT false""")
    op.execute("CREATE INDEX ix_incidents_open_handled ON events.incidents (handled_auto) "
               "WHERE status IN ('new', 'acknowledged', 'investigating')")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS events.ix_incidents_open_handled")
    op.execute("""
        ALTER TABLE events.incidents DROP COLUMN verdict, DROP COLUMN verdict_confidence, DROP COLUMN verdict_reason,
            DROP COLUMN verdict_action, DROP COLUMN verdict_evidence, DROP COLUMN verdict_at, DROP COLUMN handled_auto,
            DROP COLUMN handled_reason, DROP COLUMN handled_override""")
