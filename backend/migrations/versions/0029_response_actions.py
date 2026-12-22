"""Response actions: a containment action is requested by one person and approved by another with a fresh
authentication code. In this first step Cyber Sentinel changes nothing on any system: an approved action is carried
out by hand and recorded here, with how to undo it. Every step is also written to the audit log.

Revision ID: 0029
Revises: 0028
Create Date: 2026-12-22
"""
from alembic import op

revision = "0029"
down_revision = "0028"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE core.response_actions (
            id bigserial PRIMARY KEY,
            created_at timestamptz NOT NULL DEFAULT now(),
            action varchar(32) NOT NULL,
            system varchar(64) NOT NULL,
            target varchar(256) NOT NULL,
            reason varchar(1000) NOT NULL,
            incident_id bigint,
            status varchar(16) NOT NULL DEFAULT 'pending',
            requested_by varchar(64) NOT NULL,
            expires_at timestamptz NOT NULL,
            decided_by varchar(64),
            decided_at timestamptz,
            decision_note varchar(500),
            self_approved boolean NOT NULL DEFAULT false,
            closed_by varchar(64),
            closed_at timestamptz,
            closed_note varchar(500),
            done_by varchar(64),
            done_at timestamptz,
            done_note varchar(1000),
            undone_by varchar(64),
            undone_at timestamptz,
            undone_note varchar(1000)
        )""")
    op.execute("CREATE INDEX response_actions_status ON core.response_actions (status, created_at DESC)")


def downgrade() -> None:
    op.execute("DROP TABLE core.response_actions")
