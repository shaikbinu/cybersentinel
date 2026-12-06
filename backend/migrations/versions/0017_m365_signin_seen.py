"""Microsoft 365: where each account has signed in successfully (account, address, country, first and last time).

Used to judge a successful sign-in per account (an address or country new for that account) and to learn the
organisation's own shared addresses (many accounts sign in from them). Kept 90 days.

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-05
"""
from alembic import op

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE events.m365_signin_seen (
            account varchar(256) NOT NULL,
            ip varchar(64) NOT NULL,
            country varchar(8),
            first_seen timestamptz NOT NULL,
            last_seen timestamptz NOT NULL,
            successes integer NOT NULL DEFAULT 1,
            PRIMARY KEY (account, ip)
        )""")
    op.execute("CREATE INDEX m365_signin_seen_ip ON events.m365_signin_seen (ip, last_seen)")


def downgrade() -> None:
    op.execute("DROP TABLE events.m365_signin_seen")
