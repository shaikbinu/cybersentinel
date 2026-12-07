"""Vulnerabilities page: per-host vulnerabilities from the Wazuh vulnerability detector, and the full CISA Known
Exploited Vulnerabilities catalogue (to flag CVEs that attackers use).

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-06
"""
from alembic import op

revision = "0022"
down_revision = "0021"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE TABLE intel.kev (
            cve varchar(32) PRIMARY KEY,
            date_added date,
            due_date date,
            ransomware boolean NOT NULL DEFAULT false,
            product varchar(200),
            name varchar(300)
        )""")
    op.execute("""
        CREATE TABLE assets.vulnerabilities (
            id bigserial PRIMARY KEY,
            source varchar(32) NOT NULL,
            agent_id varchar(64) NOT NULL,
            host varchar(128) NOT NULL,
            os varchar(128),
            cve varchar(32) NOT NULL,
            severity varchar(16) NOT NULL,
            score real,
            package varchar(200) NOT NULL DEFAULT '',
            version varchar(100),
            published timestamptz,
            detected_at timestamptz,
            description varchar(500),
            reference varchar(500),
            updated_at timestamptz NOT NULL,
            UNIQUE (source, agent_id, cve, package)
        )""")
    op.execute("CREATE INDEX vulnerabilities_cve ON assets.vulnerabilities (cve)")
    op.execute("CREATE INDEX vulnerabilities_host ON assets.vulnerabilities (host)")


def downgrade() -> None:
    op.execute("DROP TABLE assets.vulnerabilities")
    op.execute("DROP TABLE intel.kev")
