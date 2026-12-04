"""Wazuh connector (module 2): normalised alerts, endpoints (agents) and connector status.

Alerts above the configured Wazuh rule level are kept here for the SOC console; the raw event stream
stays in the Wazuh indexer. Module 3 adds the NATS pipeline and correlation into incidents.

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-04
"""
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
    CREATE SCHEMA IF NOT EXISTS events;
    CREATE TABLE events.alerts (
        id               bigserial PRIMARY KEY,
        source           varchar(32) NOT NULL,
        external_id      varchar(200) NOT NULL,
        ts               timestamptz NOT NULL,
        severity         varchar(16) NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
        level            smallint NOT NULL,
        rule_id          varchar(32) NOT NULL,
        rule_description varchar(300) NOT NULL,
        rule_groups      text[] NOT NULL DEFAULT '{}',
        mitre_ids        text[] NOT NULL DEFAULT '{}',
        mitre_tactics    text[] NOT NULL DEFAULT '{}',
        agent_id         varchar(32),
        agent_name       varchar(128),
        agent_ip         varchar(64),
        src_ip           varchar(64),
        location         varchar(300),
        raw              jsonb NOT NULL,
        ingested_at      timestamptz NOT NULL DEFAULT now(),
        UNIQUE (source, external_id)
    );
    CREATE INDEX alerts_ts_idx ON events.alerts (ts DESC);
    CREATE INDEX alerts_sev_ts_idx ON events.alerts (severity, ts DESC);
    CREATE INDEX alerts_agent_ts_idx ON events.alerts (agent_name, ts DESC);

    CREATE SCHEMA IF NOT EXISTS assets;
    CREATE TABLE assets.endpoints (
        source      varchar(32) NOT NULL,
        external_id varchar(32) NOT NULL,
        name        varchar(128) NOT NULL,
        ip          varchar(64),
        os          varchar(128),
        status      varchar(32) NOT NULL,
        version     varchar(64),
        groups      text[] NOT NULL DEFAULT '{}',
        last_seen   timestamptz,
        updated_at  timestamptz NOT NULL,
        PRIMARY KEY (source, external_id)
    );

    CREATE TABLE core.connector_status (
        name          varchar(32) PRIMARY KEY,
        last_attempt  timestamptz,
        last_success  timestamptz,
        last_error    varchar(500),
        detail        jsonb NOT NULL DEFAULT '{}'
    );
    """)


def downgrade() -> None:
    op.execute("DROP TABLE core.connector_status; DROP SCHEMA assets CASCADE; DROP SCHEMA events CASCADE")
