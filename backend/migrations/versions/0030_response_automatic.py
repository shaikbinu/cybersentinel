"""Response actions carried out by Cyber Sentinel itself: an approved isolation can be sent to SentinelOne by the
SentinelOne connector (disconnect from network), and undone the same way (reconnect). The request records whether
that was chosen at approval, the agent it applies to, and the last error.

Revision ID: 0030
Revises: 0029
Create Date: 2026-12-22
"""
from alembic import op

revision = "0030"
down_revision = "0029"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE core.response_actions "
               "ADD COLUMN auto boolean NOT NULL DEFAULT false, "
               "ADD COLUMN agent_id varchar(64), "
               "ADD COLUMN error varchar(500), "
               "ADD COLUMN undo_requested_by varchar(64), "
               "ADD COLUMN undo_requested_at timestamptz")


def downgrade() -> None:
    op.execute("ALTER TABLE core.response_actions DROP COLUMN auto, DROP COLUMN agent_id, DROP COLUMN error, "
               "DROP COLUMN undo_requested_by, DROP COLUMN undo_requested_at")
