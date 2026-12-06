"""Active Directory computer objects of the latest assessment, matched against endpoint agents (coverage).

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-06
"""
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE assets.ad_computers (
            dn varchar(512) PRIMARY KEY,
            name varchar(128) NOT NULL,
            dns varchar(256),
            os varchar(128),
            enabled boolean NOT NULL DEFAULT true,
            last_logon timestamptz,
            updated_at timestamptz NOT NULL
        )""")
    op.execute("CREATE INDEX ad_computers_name ON assets.ad_computers (name)")


def downgrade() -> None:
    op.execute("DROP TABLE assets.ad_computers")
