"""The score of an incident, factor by factor, its lane, and the check of the Drop lane by a person.

Stage 1 step 3 of the detection intelligence plan. The score engine (scoring.py) reads the evidence pack and writes
the factors it counted, their sum (0 to 100) and the lane: fast, alert, queue or drop. A sample of the Drop lane is
shown to a person, whose answer (agreed or disagreed) is kept on the incident.

Only columns on events.incidents, which is already a customer-owned table with its row-level security policy.

Revision ID: 0040
Revises: 0039
"""

from alembic import op

revision = "0040"
down_revision = "0039"
branch_labels = None
depends_on = None

COLUMNS = (
    ("score", "integer"),
    ("score_factors", "jsonb NOT NULL DEFAULT '[]'"),
    ("lane", "varchar(8)"),
    ("lane_reason", "varchar(300)"),
    ("score_basis", "varchar(120)"),
    ("score_at", "timestamptz"),
    ("drop_audit", "varchar(16)"),
    ("drop_audit_by", "varchar(64)"),
    ("drop_audit_at", "timestamptz"),
    ("drop_audit_note", "varchar(500)"),
)


def upgrade() -> None:
    for name, kind in COLUMNS:
        op.execute(f"ALTER TABLE events.incidents ADD COLUMN {name} {kind}")
    op.execute("CREATE INDEX incidents_lane_idx ON events.incidents (lane, last_seen)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS events.incidents_lane_idx")
    for name, _ in reversed(COLUMNS):
        op.execute(f"ALTER TABLE events.incidents DROP COLUMN IF EXISTS {name}")
