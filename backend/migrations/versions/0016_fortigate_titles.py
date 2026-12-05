"""FortiGate alert titles without user names: user names are attacker-chosen text and stay in the alert data
(raw.user). Rewrites the titles of FortiGate login alerts already stored.

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-05
"""
import sqlalchemy as sa
from alembic import op

revision = "0016"
down_revision = "0015"
branch_labels = None
depends_on = None

TITLES = {
    "fgt-vpn-login-fail": "SSL VPN login failed",
    "fgt-admin-login-fail": "FortiGate administrator login failed",
    "fgt-admin-locked": "FortiGate administrator account locked out",
    "fgt-auth-fail": "Firewall user authentication failed",
}


def upgrade() -> None:
    for rule, title in TITLES.items():
        op.get_bind().execute(sa.text("UPDATE events.alerts SET rule_description = :t "
                                      "WHERE source = 'fortigate' AND rule_id = :r"), {"t": title, "r": rule})


def downgrade() -> None:
    pass   # the user name is still in raw.user; the old titles are not needed
