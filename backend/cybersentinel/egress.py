"""Egress approvals for integrations, used by deploy step 35 on the server (never by the console).

    python -m cybersentinel.egress list                     pending and approved hosts, tab-separated
    python -m cybersentinel.egress decide HOST approved|rejected BY
    python -m cybersentinel.egress approved                 approved hosts, one per line (the proxy allowlist)

A host is only ever written to the proxy allowlist by step 35 after an administrator typed "yes" for it on the
server. Host names are checked against a strict pattern so nothing else can reach the proxy configuration.
"""

import sys
from datetime import UTC, datetime

from sqlalchemy import select

from . import integrations as ig
from .models import EgressHost


def _users(db) -> dict[str, list[str]]:
    users: dict[str, list[str]] = {}
    for name, k, r in ig.instances(db):
        if not k.addable:
            continue
        for h in ig.hosts_for(k, ig.settings(db, name)):
            users.setdefault(h, []).append(r.label if r and r.label else k.label)
    return users


def main(argv: list[str]) -> int:
    from .db import _sessionmaker
    db = _sessionmaker()()
    try:
        if argv[:1] == ["list"]:
            users = _users(db)
            for e in db.execute(select(EgressHost).order_by(EgressHost.status, EgressHost.host)).scalars():
                if ig.HOST_RE.match(e.host):
                    print(f"{e.status}\t{e.host}\t{', '.join(users.get(e.host, [])) or 'no integration uses it now'}"
                          f"\t{e.requested_by}")
            return 0
        if argv[:1] == ["approved"]:
            for e in db.execute(select(EgressHost).where(EgressHost.status == "approved")
                                .order_by(EgressHost.host)).scalars():
                if ig.HOST_RE.match(e.host):
                    print(e.host)
            return 0
        if len(argv) == 4 and argv[0] == "decide" and argv[2] in ("approved", "rejected", "pending"):
            e = db.get(EgressHost, argv[1])
            if e is None or not ig.HOST_RE.match(e.host):
                print(f"unknown host {argv[1]}", file=sys.stderr)
                return 1
            e.status, e.decided_at, e.decided_by = argv[2], datetime.now(UTC), argv[3][:64]
            from . import audit
            audit.record(db, f"egress.{argv[2]}", actor=argv[3][:64], object_type="egress_host", object_id=e.host,
                         details={"on": "server (step 35)"})
            db.commit()
            return 0
        print(__doc__, file=sys.stderr)
        return 2
    finally:
        db.close()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
