"""Threat-intelligence feed items (CISA KEV, NVD) for the console ticker; an early slice of module 4.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-04
"""
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE SCHEMA IF NOT EXISTS intel;
    CREATE TABLE intel.feed_items (
        id           bigserial PRIMARY KEY,
        source       varchar(32) NOT NULL,
        external_id  varchar(64) NOT NULL,
        title        varchar(300) NOT NULL,
        summary      varchar(1000),
        severity     varchar(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        exploited    boolean NOT NULL DEFAULT false,
        published_at timestamptz NOT NULL,
        url          varchar(500),
        retrieved_at timestamptz NOT NULL,
        UNIQUE (source, external_id)
    );
    CREATE INDEX feed_items_published_idx ON intel.feed_items (published_at DESC);
    CREATE TABLE intel.feed_status (
        source        varchar(32) PRIMARY KEY,
        last_attempt  timestamptz,
        last_success  timestamptz,
        last_error    varchar(500),
        items_total   integer NOT NULL DEFAULT 0
    );
    """)


def downgrade() -> None:
    op.execute("DROP SCHEMA intel CASCADE")
