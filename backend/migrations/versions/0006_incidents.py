"""Incidents (module 3): opened automatically from level 12+ alerts and from correlation rules, worked by analysts.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-04
"""
from alembic import op

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE TABLE events.incidents (
        id           bigserial PRIMARY KEY,
        title        varchar(300) NOT NULL,
        severity     varchar(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
        status       varchar(24) NOT NULL DEFAULT 'new'
                     CHECK (status IN ('new', 'acknowledged', 'investigating', 'resolved', 'false_positive')),
        rule         varchar(64) NOT NULL,
        dedup_key    varchar(300) NOT NULL,
        summary      varchar(1000) NOT NULL DEFAULT '',
        agent_name   varchar(128),
        src_ip       varchar(64),
        mitre_ids    text[] NOT NULL DEFAULT '{}',
        alert_count  integer NOT NULL DEFAULT 0,
        first_seen   timestamptz NOT NULL,
        last_seen    timestamptz NOT NULL,
        assignee     varchar(64),
        resolution   varchar(1000),
        created_by   varchar(64) NOT NULL DEFAULT 'system',
        created_at   timestamptz NOT NULL DEFAULT now(),
        updated_at   timestamptz NOT NULL DEFAULT now(),
        closed_at    timestamptz
    );
    CREATE INDEX incidents_open ON events.incidents (status, last_seen DESC);
    CREATE INDEX incidents_key ON events.incidents (dedup_key, last_seen DESC);

    CREATE TABLE events.incident_alerts (
        incident_id  bigint NOT NULL REFERENCES events.incidents (id) ON DELETE CASCADE,
        alert_id     bigint NOT NULL REFERENCES events.alerts (id) ON DELETE CASCADE,
        PRIMARY KEY (incident_id, alert_id)
    );
    CREATE UNIQUE INDEX incident_alerts_alert ON events.incident_alerts (alert_id);

    CREATE TABLE events.incident_notes (
        id           bigserial PRIMARY KEY,
        incident_id  bigint NOT NULL REFERENCES events.incidents (id) ON DELETE CASCADE,
        ts           timestamptz NOT NULL DEFAULT now(),
        author       varchar(64) NOT NULL,
        kind         varchar(16) NOT NULL CHECK (kind IN ('note', 'status', 'assign', 'system')),
        text         varchar(4000) NOT NULL
    );
    CREATE INDEX incident_notes_incident ON events.incident_notes (incident_id, ts);
    """)


def downgrade() -> None:
    op.execute("DROP TABLE events.incident_notes; DROP TABLE events.incident_alerts; DROP TABLE events.incidents")
