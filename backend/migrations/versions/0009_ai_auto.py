"""Automatic AI summaries (module 5): who triggered a request (an analyst or the system) and how many alerts the
incident had when it was summarised, so the worker knows when an incident has grown enough to summarise again.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-05
"""
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE core.ai_requests
        ADD COLUMN trigger varchar(8) NOT NULL DEFAULT 'user' CHECK (trigger IN ('user', 'auto')),
        ADD COLUMN alert_count integer;
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE core.ai_requests DROP COLUMN trigger, DROP COLUMN alert_count")
