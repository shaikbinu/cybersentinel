"""Active Directory security assessment (module 7): assessment runs and their findings. Read-only collection over
LDAPS by the cs-ad collector; nothing is ever written to the directory.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-05
"""
from alembic import op

revision = "0014"
down_revision = "0013"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE SCHEMA IF NOT EXISTS ad;
    CREATE TABLE ad.assessments (
        id            bigserial PRIMARY KEY,
        status        varchar(16) NOT NULL DEFAULT 'requested',   -- requested | running | done | failed
        trigger       varchar(16) NOT NULL DEFAULT 'schedule',    -- schedule | user
        requested_by  varchar(64) NOT NULL DEFAULT 'system',
        requested_at  timestamptz NOT NULL DEFAULT now(),
        started_at    timestamptz,
        finished_at   timestamptz,
        domain        varchar(253),
        dc            varchar(64),
        score         integer,
        counts        jsonb NOT NULL DEFAULT '{}',
        error         varchar(500)
    );
    CREATE INDEX assessments_recent ON ad.assessments (requested_at DESC);
    CREATE TABLE ad.findings (
        id             bigserial PRIMARY KEY,
        assessment_id  bigint NOT NULL REFERENCES ad.assessments(id) ON DELETE CASCADE,
        check_id       varchar(48) NOT NULL,
        category       varchar(24) NOT NULL,
        severity       varchar(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low', 'info')),
        title          varchar(300) NOT NULL,
        count          integer NOT NULL DEFAULT 0,
        summary        varchar(1000) NOT NULL DEFAULT '',
        recommendation varchar(1000) NOT NULL DEFAULT '',
        objects        jsonb NOT NULL DEFAULT '[]'
    );
    CREATE INDEX findings_assessment ON ad.findings (assessment_id);
    """)


def downgrade() -> None:
    op.execute("DROP SCHEMA ad CASCADE")
