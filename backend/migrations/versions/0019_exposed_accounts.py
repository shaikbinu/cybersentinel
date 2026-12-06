"""Dark web and exposure monitoring: own email accounts found in public breach data (XposedOrNot, HIBP).

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-06
"""
from alembic import op

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE events.exposed_accounts (
            source varchar(64) NOT NULL,
            account varchar(256) NOT NULL,
            exposed boolean NOT NULL DEFAULT false,
            breaches jsonb NOT NULL DEFAULT '[]'::jsonb,
            first_seen timestamptz,
            checked_at timestamptz NOT NULL,
            PRIMARY KEY (source, account)
        )""")
    op.execute("CREATE INDEX exposed_accounts_checked ON events.exposed_accounts (source, checked_at)")


def downgrade() -> None:
    op.execute("DROP TABLE events.exposed_accounts")
