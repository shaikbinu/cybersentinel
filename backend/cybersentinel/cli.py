"""Operator commands, run inside the API container:

    docker exec -it cs-api python -m cybersentinel.cli migrate
    docker exec -it cs-api python -m cybersentinel.cli create-admin --username jdoe --name "J Doe"

create-admin prints a one-time password; MFA enrolment and a new password are forced at first sign-in.
"""

import argparse
import sys
from datetime import UTC, datetime

from sqlalchemy import select

from . import audit
from .bootstrap import migrate, sync_catalogue
from .db import _sessionmaker
from .models import User, UserRole
from .security import generate_temporary_password, hash_password


def create_admin(username: str, name: str, email: str | None) -> int:
    db = _sessionmaker()()
    try:
        username = username.strip().lower()
        if db.execute(select(User.id).where(User.username == username)).first():
            print(f"user {username} already exists", file=sys.stderr)
            return 1
        now = datetime.now(UTC)
        temp = generate_temporary_password()
        user = User(username=username, display_name=name, email=email, org="provider",
                    password_hash=hash_password(temp), must_change_password=True, created_at=now, updated_at=now)
        user.roles = [UserRole(role_code="platform_admin", granted_at=now)]
        db.add(user)
        db.flush()
        audit.record(db, "user.create", actor="cli", object_type="user", object_id=str(user.id),
                     details={"username": username, "org": "provider", "roles": ["platform_admin"], "via": "cli"})
        db.commit()
    finally:
        db.close()
    print(f"Platform Administrator '{username}' created.")
    print(f"One-time password: {temp}")
    print("Sign in at the console; you will be asked to set up MFA and choose a new password.")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cybersentinel.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="apply database migrations and sync roles")
    ca = sub.add_parser("create-admin", help="create a Platform Administrator")
    ca.add_argument("--username", required=True)
    ca.add_argument("--name", required=True)
    ca.add_argument("--email")
    args = ap.parse_args(argv)
    if args.cmd == "migrate":
        migrate()
        db = _sessionmaker()()
        try:
            sync_catalogue(db)
        finally:
            db.close()
        print("migrations applied, roles synced")
        return 0
    return create_admin(args.username, args.name, args.email)


if __name__ == "__main__":
    sys.exit(main())
