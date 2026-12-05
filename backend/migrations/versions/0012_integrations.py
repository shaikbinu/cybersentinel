"""Integrations page: one row per integration with its on/off switch, non-secret settings, when its credentials
(kept in OpenBao, never here) were last changed, and connection-test requests and results.

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-05
"""
from alembic import op

revision = "0012"
down_revision = "0011"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE core.integrations (
        name                varchar(32) PRIMARY KEY,
        enabled             boolean NOT NULL DEFAULT true,
        settings            jsonb NOT NULL DEFAULT '{}',
        secret_fields       text[] NOT NULL DEFAULT '{}',
        secret_updated_at   timestamptz,
        secret_updated_by   varchar(64),
        test_requested_at   timestamptz,
        test_requested_by   varchar(64),
        test_result         jsonb,
        updated_at          timestamptz NOT NULL DEFAULT now(),
        updated_by          varchar(64) NOT NULL DEFAULT 'system'
    );
    """)


def downgrade() -> None:
    op.execute("DROP TABLE core.integrations")
