"""The root cause of an incident.

When one weakness of a customer explains several open incidents (Microsoft 365 does not ask for MFA, so thirty
accounts signed in from abroad with a password alone), causes.py names it on each of them and the Incidents page shows
one issue with the incidents under it. Nothing is closed or hidden: the incidents stay open and are judged again on
every pass.

  events.incidents     cause (the key of the root cause, or NULL)

Only a column on a table that already has its row-level security policy.

Revision ID: 0042
Revises: 0041
"""

from alembic import op

revision = "0042"
down_revision = "0041"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("ALTER TABLE events.incidents ADD COLUMN cause varchar(48)")
    op.execute("CREATE INDEX incidents_cause_idx ON events.incidents (cause) WHERE cause IS NOT NULL")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS events.incidents_cause_idx")
    op.execute("ALTER TABLE events.incidents DROP COLUMN IF EXISTS cause")
