"""Incidents get a rule code (for example ID-01) and a subject (the account, host or address it is about), shown as
their own columns on the Alerts page. Existing incidents are filled from their rule and asset.

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-06
"""
from alembic import op

revision = "0018"
down_revision = "0017"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE events.incidents ADD COLUMN code varchar(16), ADD COLUMN subject varchar(256)")
    op.execute("""
        UPDATE events.incidents SET
          code = CASE rule
            WHEN 'known_bad_ip' THEN 'NET-01' WHEN 'web_threat' THEN 'NET-02' WHEN 'password_spray' THEN 'EP-02'
            WHEN 'attack_chain' THEN 'EP-03' WHEN 'spread' THEN 'EP-04' WHEN 'cloud_spray' THEN 'ID-04'
            WHEN 'm365_account' THEN CASE WHEN title LIKE 'Emergency%' THEN 'ID-03'
                                          WHEN title LIKE 'Suspicious%' THEN 'ID-02' ELSE 'ID-01' END
            ELSE 'EP-01' END,
          subject = COALESCE(CASE WHEN rule = 'web_threat' THEN src_ip END, agent_name, src_ip)""")


def downgrade() -> None:
    op.execute("ALTER TABLE events.incidents DROP COLUMN code, DROP COLUMN subject")
