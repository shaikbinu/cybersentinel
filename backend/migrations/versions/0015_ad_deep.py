"""AD deep assessment (module 7, on demand): the kind of each assessment run.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-05
"""
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE ad.assessments ADD COLUMN kind varchar(16) NOT NULL DEFAULT 'standard' "
               "CHECK (kind IN ('standard', 'deep'))")


def downgrade() -> None:
    op.execute("ALTER TABLE ad.assessments DROP COLUMN kind")
