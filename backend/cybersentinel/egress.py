"""Egress approvals for integrations: read by the host helper (cs-egress-sync timer) and deploy step 35.

    python -m cybersentinel.egress list                     pending and approved hosts, tab-separated
    python -m cybersentinel.egress decide HOST approved|rejected BY
    python -m cybersentinel.egress approved [sentinelone]   approved hosts, one per line (the intel worker's proxy
                                                            allowlist, or the SentinelOne connector's)
    python -m cybersentinel.egress ad-dcs                   AD domain controllers set on the Integrations page
    python -m cybersentinel.egress ad-applied [IP ...]      the host helper applied these to the firewall
    python -m cybersentinel.egress lan-targets NAME         FortiGate / Clear NDR address(es): "IP PORT" per line
    python -m cybersentinel.egress lan-applied NAME [IP:PORT ...]   the host helper applied these

Hosts are approved on the Integrations page (administrator, fresh MFA code, a second administrator when there is
one) or with step 35 on the server. The host helper copies only valid, approved host names (at most
MAX_EGRESS_HOSTS) into the proxy allowlist for the intel worker.
"""

import sys
from datetime import UTC, datetime

from sqlalchemy import select

from . import integrations as ig
from .models import EgressHost


def main(argv: list[str]) -> int:
    from .db import _sessionmaker
    db = _sessionmaker()()
    try:
        if argv[:1] == ["list"]:
            users = ig.egress_users(db)
            for e in db.execute(select(EgressHost).order_by(EgressHost.status, EgressHost.host)).scalars():
                if ig.HOST_RE.match(e.host):
                    print(f"{e.status}\t{e.host}\t{', '.join(users.get(e.host, [])) or 'no integration uses it now'}"
                          f"\t{e.requested_by}")
            return 0
        if argv[:1] == ["approved"]:
            for h in ig.approved_hosts(db, argv[1] if len(argv) > 1 else None):
                print(h)
            return 0
        if argv[:1] == ["ad-dcs"]:
            from .connectors import ad
            for d in ad.wanted_dcs(db):
                print(d)
            return 0
        if argv[:1] == ["lan-targets"] and len(argv) == 2:
            from .connectors import lan
            if argv[1] not in lan.TARGETS:
                print(f"unknown connector {argv[1]}", file=sys.stderr)
                return 2
            for ip, port in lan.wanted(db, argv[1]):
                print(f"{ip} {port}")
            return 0
        if argv[:1] == ["lan-applied"] and len(argv) >= 2:
            from .connectors import lan
            if argv[1] not in lan.TARGETS:
                print(f"unknown connector {argv[1]}", file=sys.stderr)
                return 2
            pairs = []
            for x in argv[2:]:
                ip, _, port = x.partition(":")
                if port.isdigit():
                    pairs.append((ip, int(port)))
            lan.record_applied(db, argv[1], pairs)
            return 0
        if argv[:1] == ["ad-applied"]:
            from .connectors import ad
            ad.record_applied(db, argv[1:])
            return 0
        if len(argv) == 4 and argv[0] == "decide" and argv[2] in ("approved", "rejected", "pending"):
            e = db.get(EgressHost, argv[1])
            if e is None or (argv[2] == "approved" and ig.egress_host_allowed(e.host)):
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
