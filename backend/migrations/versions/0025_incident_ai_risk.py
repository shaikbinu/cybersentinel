"""Incident risk: the rule verdict's risk (0-100) and the local AI's own risk score with its reasons and whether it
agrees with the rule. The AI can only raise attention; it never closes or hides an incident.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-07
"""
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE events.incidents
            ADD COLUMN verdict_score integer,
            ADD COLUMN ai_score integer,
            ADD COLUMN ai_agreement varchar(16),
            ADD COLUMN ai_reasons jsonb NOT NULL DEFAULT '[]'::jsonb,
            ADD COLUMN ai_needs_human boolean NOT NULL DEFAULT false,
            ADD COLUMN ai_basis varchar(64),
            ADD COLUMN ai_model varchar(64),
            ADD COLUMN ai_at timestamptz""")


def downgrade() -> None:
    op.execute("""
        ALTER TABLE events.incidents DROP COLUMN verdict_score, DROP COLUMN ai_score, DROP COLUMN ai_agreement,
            DROP COLUMN ai_reasons, DROP COLUMN ai_needs_human, DROP COLUMN ai_basis, DROP COLUMN ai_model,
            DROP COLUMN ai_at""")
