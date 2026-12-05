"""Operator commands, run inside the API container:

    docker exec -it cs-api python -m cybersentinel.cli migrate
    docker exec -it cs-api python -m cybersentinel.cli create-admin --username jdoe --name "J Doe"
    docker exec -it cs-api python -m cybersentinel.cli grant-role --username jdoe --role soc_lead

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


def grant_role(username: str, role: str) -> int:
    """Operator break-glass for role changes (an admin cannot change their own roles in the console)."""
    from . import rbac
    db = _sessionmaker()()
    try:
        user = db.execute(select(User).where(User.username == username.strip().lower())).scalar_one_or_none()
        if user is None:
            print(f"no user {username}", file=sys.stderr)
            return 1
        if role not in rbac.roles_allowed_for_org(user.org):
            print(f"role {role} is not valid for {user.org} users", file=sys.stderr)
            return 1
        if role in user.role_codes:
            print(f"{username} already has {role}")
            return 0
        before = user.role_codes
        user.roles.append(UserRole(role_code=role, granted_at=datetime.now(UTC)))
        db.flush()
        audit.record(db, "user.update", actor="cli", object_type="user", object_id=str(user.id),
                     details={"username": user.username, "roles": {"from": before, "to": user.role_codes},
                              "via": "cli"})
        db.commit()
    finally:
        db.close()
    print(f"{username} now has {role}; it applies from their next sign-in.")
    return 0


def show_noise(hours: int) -> int:
    from datetime import timedelta

    from . import noise
    since = datetime.now(UTC) - timedelta(hours=hours)
    db = _sessionmaker()()
    try:
        rules, agents = noise.top_rules(db, since), noise.top_agents(db, since)
        print(f"Alerts in the last {hours} h: {noise.suppressed_count(db, since)} suppressed\n")
        print("Top rules                                                        count  agents  state")
        for r in rules:
            desc = (r['description'] or '')[:48]
            print(f"  {r['rule_id']:>6}  L{r['level']:<2} {desc:<48} {r['count']:>7} {r['agents']:>7}"
                  f"  {'suppressed' if r['suppressed'] else 'shown'}")
        print("\nTop agents                         count  suppressed  rules")
        for a in agents:
            print(f"  {a['agent'][:30]:<30} {a['count']:>7} {a['suppressed']:>11} {a['rules']:>6}")
    finally:
        db.close()
    return 0


def ai_check() -> int:
    """End-to-end AI check used by deploy step 33: API -> AI Gateway -> local model, recorded in the audit trail."""
    from . import ai
    from .models import AiRequest
    st = ai.status()
    print(f"AI enabled: {st['enabled']}, available: {st['available']}, models: {', '.join(st['models']) or '-'}"
          + (f" ({st['detail']})" if st["detail"] else ""))
    if not st["available"]:
        return 1
    db = _sessionmaker()()
    try:
        row = ai.start(db, user_id=None, username="system", purpose="ai_check", object_type=None, object_id=None,
                       prompt="Reply with the single word READY.")
        db.commit()
        rid = row.id
    finally:
        db.close()
    ai.run(rid, system="/no_think\nYou are a health check. Follow the user's instruction exactly.", schema=None)
    db = _sessionmaker()()
    try:
        row = db.get(AiRequest, rid)
        if row.status != "ok":
            print(f"AI check failed: {row.error}")
            return 1
        print(f"AI check ok: model {row.model} answered {row.response.strip()[:60]!r} in "
              f"{(row.duration_ms or 0) / 1000:.1f} s (audit trail request #{rid})")
        return 0
    finally:
        db.close()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="cybersentinel.cli")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("migrate", help="apply database migrations and sync roles")
    ca = sub.add_parser("create-admin", help="create a Platform Administrator")
    ca.add_argument("--username", required=True)
    ca.add_argument("--name", required=True)
    ca.add_argument("--email")
    gr = sub.add_parser("grant-role", help="add a role to a user (audited)")
    gr.add_argument("--username", required=True)
    gr.add_argument("--role", required=True)
    nz = sub.add_parser("noise", help="top alert rules and agents, with what is suppressed")
    nz.add_argument("--hours", type=int, default=24)
    sub.add_parser("incidents", help="evaluate recent alerts now and open or extend incidents")
    sub.add_parser("ai-check", help="ask the local model a one-word question through the AI Gateway (audited)")
    args = ap.parse_args(argv)
    if args.cmd == "incidents":
        from . import incidents
        db = _sessionmaker()()
        try:
            print(incidents.run(db))
        finally:
            db.close()
        return 0
    if args.cmd == "ai-check":
        return ai_check()
    if args.cmd == "noise":
        return show_noise(args.hours)
    if args.cmd == "migrate":
        migrate()
        db = _sessionmaker()()
        try:
            sync_catalogue(db)
        finally:
            db.close()
        print("migrations applied, roles synced")
        return 0
    if args.cmd == "grant-role":
        return grant_role(args.username, args.role)
    return create_admin(args.username, args.name, args.email)


if __name__ == "__main__":
    sys.exit(main())
