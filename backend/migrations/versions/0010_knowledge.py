"""Knowledge search for the local AI (module 6): runbooks written by the team, and an index of text chunks with
their embeddings (from closed incidents, CISA KEV and runbooks). Embeddings are stored as real[] and compared in
the application; the corpus is small. pgvector (installed on VM2) is the upgrade path when it grows.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-05
"""
from alembic import op

revision = "0010"
down_revision = "0009"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE intel.knowledge_docs (
        id          bigserial PRIMARY KEY,
        title       varchar(200) NOT NULL,
        body        text NOT NULL,
        created_by  varchar(64) NOT NULL,
        created_at  timestamptz NOT NULL DEFAULT now(),
        updated_at  timestamptz NOT NULL DEFAULT now()
    );
    CREATE TABLE intel.knowledge_chunks (
        id           bigserial PRIMARY KEY,
        source       varchar(16) NOT NULL CHECK (source IN ('incident', 'kev', 'runbook')),
        ref          varchar(64) NOT NULL,
        chunk_no     integer NOT NULL DEFAULT 0,
        title        varchar(300) NOT NULL,
        text         text NOT NULL,
        content_sha  char(64) NOT NULL,
        model        varchar(128) NOT NULL,
        embedding    real[] NOT NULL,
        updated_at   timestamptz NOT NULL DEFAULT now(),
        UNIQUE (source, ref, chunk_no)
    );
    ALTER TABLE core.ai_requests ADD COLUMN refs jsonb NOT NULL DEFAULT '[]';
    """)


def downgrade() -> None:
    op.execute("ALTER TABLE core.ai_requests DROP COLUMN refs; "
               "DROP TABLE intel.knowledge_chunks; DROP TABLE intel.knowledge_docs")
