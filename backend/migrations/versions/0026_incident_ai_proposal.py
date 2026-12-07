"""AI triage proposal on incidents: what the local AI suggests doing (close as benign, close as a false positive,
escalate), with its reason. A proposal is never carried out on its own: a person accepts or rejects it, and both
are in the audit log. A rejected kind is remembered so the AI does not propose it again for the same incident.

Revision ID: 0026
Revises: 0025
Create Date: 2026-12-07
"""
from alembic import op

revision = "0026"
down_revision = "0025"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        ALTER TABLE events.incidents
            ADD COLUMN ai_proposal varchar(32),
            ADD COLUMN ai_proposal_reason varchar(1000),
            ADD COLUMN ai_proposal_state varchar(16),
            ADD COLUMN ai_proposal_by varchar(64),
            ADD COLUMN ai_proposal_at timestamptz,
            ADD COLUMN ai_proposal_rejected jsonb NOT NULL DEFAULT '[]'::jsonb""")


def downgrade() -> None:
    op.execute("""
        ALTER TABLE events.incidents DROP COLUMN ai_proposal, DROP COLUMN ai_proposal_reason,
            DROP COLUMN ai_proposal_state, DROP COLUMN ai_proposal_by, DROP COLUMN ai_proposal_at,
            DROP COLUMN ai_proposal_rejected""")
