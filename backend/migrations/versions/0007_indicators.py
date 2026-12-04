"""Threat-intelligence indicators (module 4): known-bad IP addresses and networks from public feeds (and later
MISP). Alerts are matched against them at query time.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-04
"""
from alembic import op

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE intel.indicators (
        id           bigserial PRIMARY KEY,
        source       varchar(32) NOT NULL,
        kind         varchar(16) NOT NULL CHECK (kind IN ('ip', 'cidr', 'domain', 'sha256', 'md5', 'url')),
        value        varchar(500) NOT NULL,
        description  varchar(300) NOT NULL DEFAULT '',
        severity     varchar(16) NOT NULL DEFAULT 'high' CHECK (severity IN ('critical', 'high', 'medium', 'low')),
        first_seen   timestamptz NOT NULL,
        last_seen    timestamptz NOT NULL,
        UNIQUE (source, kind, value)
    );
    CREATE INDEX indicators_value ON intel.indicators (value);
    """)


def downgrade() -> None:
    op.execute("DROP TABLE intel.indicators")
