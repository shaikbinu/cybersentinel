"""Integrations added from templates (threat-intel services, generic feeds), the egress approvals they wait for,
and indicator lookups (enrichment) with their results.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-05
"""
from alembic import op

revision = "0013"
down_revision = "0012"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    ALTER TABLE core.integrations
        ADD COLUMN template   varchar(32),
        ADD COLUMN label      varchar(80),
        ADD COLUMN created_at timestamptz,
        ADD COLUMN created_by varchar(64);

    -- Internet destinations integrations need. The console only requests them; an administrator approves each one
    -- on the server (deploy step 35), which adds it to the egress proxy allowlist for the intel worker only.
    CREATE TABLE core.egress_hosts (
        host          varchar(253) PRIMARY KEY,
        status        varchar(16) NOT NULL DEFAULT 'pending',   -- pending | approved | rejected
        requested_at  timestamptz NOT NULL DEFAULT now(),
        requested_by  varchar(64) NOT NULL,
        decided_at    timestamptz,
        decided_by    varchar(64)
    );

    -- One lookup of one indicator at one service. Only the indicator value is ever sent.
    CREATE TABLE intel.lookups (
        id            bigserial PRIMARY KEY,
        provider      varchar(32) NOT NULL,
        kind          varchar(16) NOT NULL,
        value         varchar(500) NOT NULL,
        status        varchar(16) NOT NULL DEFAULT 'pending',   -- pending | ok | error | limited
        trigger       varchar(8) NOT NULL DEFAULT 'user',       -- user | auto
        incident_id   bigint REFERENCES events.incidents(id) ON DELETE SET NULL,
        requested_by  varchar(64) NOT NULL,
        requested_at  timestamptz NOT NULL DEFAULT now(),
        done_at       timestamptz,
        verdict       varchar(16),                              -- malicious | suspicious | clean | unknown
        summary       varchar(300),
        details       jsonb NOT NULL DEFAULT '{}',
        link          varchar(500)
    );
    CREATE INDEX lookups_value ON intel.lookups (kind, value, provider, requested_at DESC);
    CREATE INDEX lookups_pending ON intel.lookups (status, requested_at) WHERE status = 'pending';
    CREATE INDEX lookups_done ON intel.lookups (provider, done_at);
    """)


def downgrade() -> None:
    op.execute("""
    DROP TABLE intel.lookups;
    DROP TABLE core.egress_hosts;
    ALTER TABLE core.integrations DROP COLUMN template, DROP COLUMN label, DROP COLUMN created_at,
        DROP COLUMN created_by;
    """)
