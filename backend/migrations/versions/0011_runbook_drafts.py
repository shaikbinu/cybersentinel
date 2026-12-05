"""AI-drafted runbooks (module 6): the local model drafts a runbook from closed incidents of the same pattern; it
stays a draft, never used by the AI, until a person approves it.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-05
"""
from alembic import op

revision = "0011"
down_revision = "0010"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE intel.knowledge_docs
        ADD COLUMN status varchar(16) NOT NULL DEFAULT 'approved' CHECK (status IN ('approved', 'draft', 'rejected')),
        ADD COLUMN origin varchar(8) NOT NULL DEFAULT 'human' CHECK (origin IN ('human', 'ai')),
        ADD COLUMN pattern varchar(128),
        ADD COLUMN source_incidents bigint[] NOT NULL DEFAULT '{}',
        ADD COLUMN approved_by varchar(64),
        ADD COLUMN approved_at timestamptz,
        ADD COLUMN ai_request_id bigint;
    CREATE UNIQUE INDEX knowledge_docs_pattern ON intel.knowledge_docs (pattern) WHERE pattern IS NOT NULL;
    """)


def downgrade() -> None:
    op.execute("DROP INDEX intel.knowledge_docs_pattern; ALTER TABLE intel.knowledge_docs DROP COLUMN status, "
               "DROP COLUMN origin, DROP COLUMN pattern, DROP COLUMN source_incidents, DROP COLUMN approved_by, "
               "DROP COLUMN approved_at, DROP COLUMN ai_request_id")
