"""AI audit trail (module 5): every request the platform sends to a model, who asked, for which object, what was
sent and what came back. Rows are written by the API only; nothing here is shown as fact without the AI label.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-04
"""
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE core.ai_requests (
        id                bigserial PRIMARY KEY,
        created_at        timestamptz NOT NULL DEFAULT now(),
        finished_at       timestamptz,
        user_id           uuid,
        username          varchar(64) NOT NULL,
        purpose           varchar(64) NOT NULL,
        object_type       varchar(32),
        object_id         varchar(64),
        status            varchar(16) NOT NULL DEFAULT 'running'
                          CHECK (status IN ('running', 'ok', 'error')),
        model             varchar(128),
        prompt            text NOT NULL,
        prompt_sha256     char(64) NOT NULL,
        response          text,
        error             varchar(500),
        prompt_tokens     integer,
        completion_tokens integer,
        duration_ms       integer
    );
    CREATE INDEX ai_requests_object ON core.ai_requests (object_type, object_id, created_at DESC);
    CREATE INDEX ai_requests_created ON core.ai_requests (created_at DESC);
    """)


def downgrade() -> None:
    op.execute("DROP TABLE core.ai_requests")
