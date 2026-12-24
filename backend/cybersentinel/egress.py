"""Egress approvals for integrations: read by the host helper (cs-egress-sync timer) and deploy step 35.

    python -m cybersentinel.egress list                     pending and approved hosts, tab-separated
    python -m cybersentinel.egress decide HOST approved|rejected BY
    python -m cybersentinel.egress approved [sentinelone]   approved hosts, one per line (the intel worker's proxy
                                                            allowlist, or the SentinelOne connector's)
    python -m cybersentinel.egress ad-dcs                   AD domain controllers set on the Integrations page
    python -m cybersentinel.egress ad-applied [IP ...]      the host helper applied these to the firewall
    python -m cybersentinel.egress lan-targets NAME         FortiGate / Clear NDR address(es): "IP PORT" per line
    python -m cybersentinel.egress lan-applied NAME [IP:PORT ...]   the host helper applied these
    python -m cybersentinel.egress wazuh-ips                Wazuh servers set on Integrations cards (clients with
                                                            their own Wazuh), one address per line
    python -m cybersentinel.egress wazuh-applied [IP ...]   the host helper allows these Wazuh addresses now

Hosts are approved on the Integrations page (administrator, fresh MFA code, a second administrator when there is
one) or with step 35 on the server. The host helper copies only valid, approved host names (at most
MAX_EGRESS_HOSTS) into the proxy allowlist for the intel worker.
"""

import sys
from datetime import UTC, datetime

from sqlalchemy import select

from . import integrations as ig
from .db import set_scope
from .models import EgressHost


def _each_customer(db):
    """Make the session work for each active customer in turn, then for the whole platform again. The firewall and
    the proxy serve every customer, so what they allow is put together from all of them."""
    try:
        for cid in ig.customer_ids(db):
            db.expunge_all()   # rows read for the previous customer must not be handed out again
            set_scope(db, cid)
            yield cid
    finally:
        db.expunge_all()
        set_scope(db, None)


def _egress_sets(db) -> tuple[dict[str, set[str]], set[str]]:
    own: dict[str, set[str]] = {}
    other: set[str] = set()
    for _ in _each_customer(db):
        mine, others = ig.egress_sets(db)
        for name, hosts in mine.items():
            own.setdefault(name, set()).update(hosts)
        other |= others
    return own, other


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
            sets = _egress_sets(db)
            for h in ig.approved_hosts(db, argv[1] if len(argv) > 1 else None, sets):
                print(h)
            return 0
        if argv[:1] == ["ad-dcs"]:
            from .connectors import ad
            dcs: list[str] = []
            for _ in _each_customer(db):
                dcs += [d for d in ad.wanted_dcs(db) if d not in dcs]
            for d in dcs[:ad.MAX_DCS_ALL]:
                print(d)
            return 0
        if argv[:1] == ["lan-targets"] and len(argv) == 2:
            from .connectors import lan
            if argv[1] not in lan.TARGETS:
                print(f"unknown connector {argv[1]}", file=sys.stderr)
                return 2
            targets: list[tuple[str, int]] = []
            for _ in _each_customer(db):
                targets += [x for x in lan.wanted(db, argv[1]) if x not in targets]
            for ip, port in targets:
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
            for _ in _each_customer(db):   # each customer's card shows its own addresses as applied
                if ig.Integration.find(db, argv[1]) is not None:
                    lan.record_applied(db, argv[1], [x for x in pairs if x in lan.configured(db, argv[1])])
            return 0
        if argv[:1] == ["wazuh-ips"]:
            from .connectors import lan
            ips: list[str] = []
            for _ in _each_customer(db):
                address = str(ig.settings(db, "wazuh").get("address") or "").strip()
                if address and lan.ip_allowed(address) and address not in ips:
                    ips.append(address)
            for ip in ips:
                print(ip)
            return 0
        if argv[:1] == ["wazuh-applied"]:
            from .connectors import wazuh
            for _ in _each_customer(db):
                wazuh.record_applied(db, argv[1:])
            return 0
        if argv[:1] == ["ad-applied"]:
            from .connectors import ad
            for _ in _each_customer(db):   # each card shows its own controllers only
                if ig.Integration.find(db, ad.NAME) is not None:
                    ad.record_applied(db, [d for d in ad.wanted_dcs(db) if d in argv[1:]])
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
