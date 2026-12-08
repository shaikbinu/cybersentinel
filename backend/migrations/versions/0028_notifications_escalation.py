"""Notifications and escalation timers: an open incident nobody picks up in time is escalated (timeline note, audit,
and a message to the notification channels); core.notifications holds every message queued for a channel (Microsoft
Teams), each sent at most once per incident and event.

Revision ID: 0028
Revises: 0027
Create Date: 2026-12-08
"""
from alembic import op

revision = "0028"
down_revision = "0027"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE events.incidents ADD COLUMN escalation_level integer NOT NULL DEFAULT 0, "
               "ADD COLUMN escalated_at timestamptz")
    op.execute("""
        CREATE TABLE core.notifications (
            id bigserial PRIMARY KEY,
            created_at timestamptz NOT NULL DEFAULT now(),
            channel varchar(80) NOT NULL,
            event varchar(32) NOT NULL,
            incident_id bigint NOT NULL,
            status varchar(16) NOT NULL DEFAULT 'pending',
            attempts integer NOT NULL DEFAULT 0,
            last_attempt timestamptz,
            sent_at timestamptz,
            error varchar(500)
        )""")
    op.execute("CREATE UNIQUE INDEX notifications_once ON core.notifications (channel, event, incident_id)")
    op.execute("CREATE INDEX notifications_status ON core.notifications (status, created_at)")


def downgrade() -> None:
    op.execute("DROP TABLE core.notifications")
    op.execute("ALTER TABLE events.incidents DROP COLUMN escalation_level, DROP COLUMN escalated_at")
