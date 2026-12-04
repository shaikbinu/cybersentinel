"""Module 1 foundation: users, roles, sessions, settings and the hash-chained audit log.

Revision ID: 0001
Revises:
Create Date: 2026-12-04
"""
from alembic import op

revision = "0001"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE SCHEMA IF NOT EXISTS core")
    op.execute("CREATE SCHEMA IF NOT EXISTS audit")
    op.execute("""
    CREATE TABLE core.roles (
        code        varchar(64) PRIMARY KEY,
        name        varchar(128) NOT NULL,
        org         varchar(16) NOT NULL CHECK (org IN ('provider', 'customer')),
        description text NOT NULL
    );
    CREATE TABLE core.permissions (
        code        varchar(64) PRIMARY KEY,
        description text NOT NULL
    );
    CREATE TABLE core.role_permissions (
        role_code       varchar(64) REFERENCES core.roles(code) ON DELETE CASCADE,
        permission_code varchar(64) REFERENCES core.permissions(code) ON DELETE CASCADE,
        PRIMARY KEY (role_code, permission_code)
    );
    CREATE TABLE core.users (
        id                   uuid PRIMARY KEY,
        username             varchar(64) NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9][a-z0-9._-]{1,63}$'),
        display_name         varchar(128) NOT NULL,
        email                varchar(254),
        org                  varchar(16) NOT NULL CHECK (org IN ('provider', 'customer')),
        password_hash        text NOT NULL,
        must_change_password boolean NOT NULL DEFAULT true,
        password_changed_at  timestamptz,
        totp_secret_enc      bytea,
        totp_confirmed       boolean NOT NULL DEFAULT false,
        totp_last_step       bigint,
        disabled             boolean NOT NULL DEFAULT false,
        failed_logins        integer NOT NULL DEFAULT 0,
        locked_until         timestamptz,
        last_login_at        timestamptz,
        created_at           timestamptz NOT NULL,
        updated_at           timestamptz NOT NULL
    );
    CREATE TABLE core.user_roles (
        user_id    uuid REFERENCES core.users(id) ON DELETE CASCADE,
        role_code  varchar(64) REFERENCES core.roles(code),
        granted_by uuid,
        granted_at timestamptz NOT NULL,
        PRIMARY KEY (user_id, role_code)
    );
    CREATE TABLE core.sessions (
        id           uuid PRIMARY KEY,
        token_hash   bytea NOT NULL UNIQUE,
        user_id      uuid NOT NULL REFERENCES core.users(id) ON DELETE CASCADE,
        mfa_ok       boolean NOT NULL DEFAULT false,
        created_at   timestamptz NOT NULL,
        last_seen_at timestamptz NOT NULL,
        expires_at   timestamptz NOT NULL,
        revoked_at   timestamptz,
        ip           inet,
        user_agent   varchar(512)
    );
    CREATE INDEX sessions_user_idx ON core.sessions (user_id) WHERE revoked_at IS NULL;
    CREATE TABLE core.settings (
        key        varchar(128) PRIMARY KEY,
        value      jsonb NOT NULL,
        updated_by uuid,
        updated_at timestamptz NOT NULL
    );

    CREATE TABLE audit.audit_log (
        id          bigserial PRIMARY KEY,
        ts          timestamptz NOT NULL,
        actor_id    uuid,
        actor       varchar(64),
        action      varchar(64) NOT NULL,
        object_type varchar(64),
        object_id   varchar(128),
        outcome     varchar(16) NOT NULL CHECK (outcome IN ('success', 'failure', 'denied')),
        ip          inet,
        trace_id    varchar(64),
        details     jsonb NOT NULL DEFAULT '{}'::jsonb,
        prev_hash   bytea NOT NULL,
        hash        bytea NOT NULL UNIQUE
    );
    CREATE INDEX audit_log_ts_idx ON audit.audit_log (ts);
    CREATE INDEX audit_log_action_idx ON audit.audit_log (action);
    CREATE INDEX audit_log_actor_idx ON audit.audit_log (actor_id);

    -- Append-only: rows can be inserted, never changed or removed.
    CREATE FUNCTION audit.forbid_change() RETURNS trigger LANGUAGE plpgsql AS $$
    BEGIN
        RAISE EXCEPTION 'audit.audit_log is append-only';
    END $$;
    CREATE TRIGGER audit_log_no_update BEFORE UPDATE OR DELETE ON audit.audit_log
        FOR EACH ROW EXECUTE FUNCTION audit.forbid_change();
    CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON audit.audit_log
        FOR EACH STATEMENT EXECUTE FUNCTION audit.forbid_change();
    """)


def downgrade() -> None:
    raise RuntimeError("the foundation migration cannot be downgraded (the audit log is append-only)")
