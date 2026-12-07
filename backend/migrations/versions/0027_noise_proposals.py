"""Noise-tuning proposals: the local AI reviews the noisiest detection rules and proposes a suppression (or says to
keep them). A proposal changes nothing until a person with detections.manage accepts it; accepting creates a normal
suppression in their name. Decisions are kept so the same rule is not proposed again for 30 days.

Revision ID: 0027
Revises: 0026
Create Date: 2026-12-08
"""
from alembic import op

revision = "0027"
down_revision = "0026"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE core.noise_proposals (
            id bigserial PRIMARY KEY,
            created_at timestamptz NOT NULL DEFAULT now(),
            source varchar(32) NOT NULL,
            rule_id varchar(32) NOT NULL,
            agent_name varchar(128),
            description varchar(300),
            level integer,
            count_24h integer NOT NULL DEFAULT 0,
            agents integer NOT NULL DEFAULT 0,
            category varchar(32) NOT NULL DEFAULT 'noise',
            reason varchar(1000) NOT NULL DEFAULT '',
            status varchar(16) NOT NULL DEFAULT 'pending',
            ai_request_id bigint,
            model varchar(128),
            decided_by varchar(64),
            decided_at timestamptz,
            suppression_id bigint
        )""")
    op.execute("CREATE INDEX noise_proposals_rule ON core.noise_proposals (source, rule_id, created_at DESC)")
    op.execute("CREATE INDEX noise_proposals_status ON core.noise_proposals (status)")


def downgrade() -> None:
    op.execute("DROP TABLE core.noise_proposals")
