"""An index for the alerts that were stored late.

The incident pass now also evaluates alerts whose own time is older than its look-back window but which were stored
within it (an outage caught up, a backfill, a log that arrived late). It finds them by the time they were stored.

  events.alerts        index on ingested_at

Revision ID: 0043
Revises: 0042
"""

from alembic import op

revision = "0043"
down_revision = "0042"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE INDEX IF NOT EXISTS alerts_ingested_idx ON events.alerts (ingested_at DESC)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS events.alerts_ingested_idx")
