"""The Claude review of an incident, and which provider answered each AI request.

Stage 1 step 4 of the detection intelligence plan. For incidents in the Alert and Fast path lanes of a client that
agreed to it, review.py sends the (masked) evidence pack to Claude through the AI Gateway and the egress proxy. The
answer is kept on the incident next to the score engine's lane, with whether the two agree.

  events.incidents     review (what Claude answered), review_lane, review_agrees, review_basis (what was reviewed),
                       review_at and review_note (why there is no review, in words)
  core.ai_requests     provider: local (the model on this server) or claude

Only columns on tables that already have their row-level security policy.

Revision ID: 0041
Revises: 0040
"""

from alembic import op

revision = "0041"
down_revision = "0040"
branch_labels = None
depends_on = None

COLUMNS = (
    ("review", "jsonb"),
    ("review_lane", "varchar(8)"),
    ("review_agrees", "boolean"),
    ("review_basis", "varchar(64)"),
    ("review_at", "timestamptz"),
    ("review_note", "varchar(500)"),
)


def upgrade() -> None:
    for name, kind in COLUMNS:
        op.execute(f"ALTER TABLE events.incidents ADD COLUMN {name} {kind}")
    op.execute("ALTER TABLE core.ai_requests ADD COLUMN provider varchar(16) NOT NULL DEFAULT 'local'")
    op.execute("CREATE INDEX ai_requests_provider_idx ON core.ai_requests (provider, created_at)")


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS core.ai_requests_provider_idx")
    op.execute("ALTER TABLE core.ai_requests DROP COLUMN IF EXISTS provider")
    for name, _ in reversed(COLUMNS):
        op.execute(f"ALTER TABLE events.incidents DROP COLUMN IF EXISTS {name}")
