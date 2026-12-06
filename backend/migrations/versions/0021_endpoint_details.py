"""Endpoint monitoring: agent protection details (SentinelOne mode, state, pending uninstall, machine type) and
which Active Directory computers are domain controllers.

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-06
"""
from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE assets.endpoints ADD COLUMN details jsonb NOT NULL DEFAULT '{}'::jsonb")
    op.execute("ALTER TABLE assets.ad_computers ADD COLUMN is_dc boolean NOT NULL DEFAULT false")


def downgrade() -> None:
    op.execute("ALTER TABLE assets.ad_computers DROP COLUMN is_dc")
    op.execute("ALTER TABLE assets.endpoints DROP COLUMN details")
