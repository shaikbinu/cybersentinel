"""The analyst's decision on an incident: true positive, benign or false positive.

Revision ID: 0031
Revises: 0030
"""

from alembic import op

revision = "0031"
down_revision = "0030"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE events.incidents
            ADD COLUMN disposition varchar(24)
                CHECK (disposition IN ('true_positive', 'benign', 'false_positive')),
            ADD COLUMN disposition_by varchar(64)
    """)
    # incidents already closed as a false positive keep that as their decision
    op.execute("UPDATE events.incidents SET disposition = 'false_positive' WHERE status = 'false_positive'")
    # the next incident of the same detection on the same subject looks up how earlier ones were closed
    op.execute("CREATE INDEX incidents_dedup_closed_idx ON events.incidents (dedup_key, closed_at DESC)")


def downgrade() -> None:
    op.execute("DROP INDEX events.incidents_dedup_closed_idx")
    op.execute("ALTER TABLE events.incidents DROP COLUMN disposition, DROP COLUMN disposition_by")
