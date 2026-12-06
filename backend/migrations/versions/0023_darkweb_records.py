"""Dark web monitoring detail: infostealer credentials, access for sale, leaks and mentions (imported reports and
the free infostealer domain summary). Passwords are never stored.

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-06
"""
from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE events.darkweb_imports (
            id serial PRIMARY KEY,
            filename varchar(200) NOT NULL,
            label varchar(120),
            imported_by varchar(64) NOT NULL,
            imported_at timestamptz NOT NULL,
            rows integer NOT NULL DEFAULT 0,
            accepted integer NOT NULL DEFAULT 0,
            skipped integer NOT NULL DEFAULT 0
        )""")
    op.execute("""
        CREATE TABLE events.darkweb_records (
            id bigserial PRIMARY KEY,
            source varchar(64) NOT NULL,
            key varchar(64) NOT NULL,
            kind varchar(24) NOT NULL,
            account varchar(256) NOT NULL DEFAULT '',
            site varchar(500) NOT NULL DEFAULT '',
            site_host varchar(255) NOT NULL DEFAULT '',
            category varchar(16) NOT NULL DEFAULT 'other',
            severity varchar(16) NOT NULL DEFAULT 'medium',
            infected_at timestamptz,
            machine varchar(128),
            ip varchar(64),
            venue varchar(128),
            status varchar(64),
            password_included boolean NOT NULL DEFAULT false,
            details jsonb NOT NULL DEFAULT '{}'::jsonb,
            import_id integer REFERENCES events.darkweb_imports (id) ON DELETE CASCADE,
            found_at timestamptz NOT NULL,
            UNIQUE (source, key)
        )""")
    op.execute("CREATE INDEX darkweb_records_account ON events.darkweb_records (account)")
    op.execute("CREATE INDEX darkweb_records_kind ON events.darkweb_records (kind)")


def downgrade() -> None:
    op.execute("DROP TABLE events.darkweb_records")
    op.execute("DROP TABLE events.darkweb_imports")
