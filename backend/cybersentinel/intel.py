"""Known-bad indicators (module 4): parse public blocklists, store them, and match alert source addresses.

Feeds (fetched by the cs-intel worker through the Squid allowlist, only when CS_FEED_INDICATORS is on):

- abuse.ch Feodo Tracker: botnet command-and-control servers (IP addresses), critical
- Spamhaus DROP: networks run by criminals or hijacked (CIDR ranges), high

Feed content is untrusted: only addresses that parse as IP addresses or networks are kept, and descriptions are
cleaned and length-limited. An indicator not seen in a feed for 7 days is removed.
"""

import ipaddress
import json
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .feeds import clean
from .models import Alert, Indicator

FEODO_URL = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
DROP_URL = "https://www.spamhaus.org/drop/drop_v4.json"
STALE = timedelta(days=7)
# Internal ranges are never treated as indicators, whatever a feed says (a poisoned feed must not flag the LAN).
_INTERNAL = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "224.0.0.0/4", "240.0.0.0/4", "::/8", "fc00::/7", "fe80::/10", "ff00::/8")]
SOURCE_NAMES = {"feodo": "abuse.ch Feodo Tracker", "spamhaus_drop": "Spamhaus DROP"}


def _internal(net: ipaddress.IPv4Network | ipaddress.IPv6Network) -> bool:
    return any(net.version == n.version and net.overlaps(n) for n in _INTERNAL)


def parse_feodo(doc: list) -> list[dict]:
    out = []
    for e in doc if isinstance(doc, list) else []:
        try:
            ip = ipaddress.ip_address(str(e.get("ip_address", "")).strip())
        except ValueError:
            continue
        if _internal(ipaddress.ip_network(ip)):
            continue
        malware = clean(e.get("malware"), 60)
        out.append({"source": "feodo", "kind": "ip", "value": str(ip), "severity": "critical",
                    "description": clean(f"Botnet C2 server{f' ({malware})' if malware else ''}, "
                                         f"port {clean(e.get('port'), 8)}", 300)})
    return out


def parse_drop(text: str) -> list[dict]:
    out = []
    for line in text.splitlines():
        try:
            e = json.loads(line)
            net = ipaddress.ip_network(str(e["cidr"]).strip(), strict=False)
        except (ValueError, KeyError, TypeError):
            continue  # the last line is metadata without a cidr
        if _internal(net) or net.prefixlen < 8:
            continue
        out.append({"source": "spamhaus_drop", "kind": "cidr", "value": str(net), "severity": "high",
                    "description": clean(f"Spamhaus DROP {e.get('sblid', '')}: do not route or peer", 300)})
    return out


def store(db: Session, source: str, items: Iterable[dict]) -> int:
    now = datetime.now(UTC)
    n = 0
    for item in items:
        stmt = insert(Indicator).values(**item, first_seen=now, last_seen=now)
        db.execute(stmt.on_conflict_do_update(index_elements=["source", "kind", "value"],
                                              set_={"last_seen": now, "description": stmt.excluded.description,
                                                    "severity": stmt.excluded.severity}))
        n += 1
    db.execute(delete(Indicator).where(Indicator.source == source, Indicator.last_seen < now - STALE))
    return n


class Matcher:
    """In-memory lookup of IP and CIDR indicators (a few thousand entries)."""

    def __init__(self, rows: Iterable[Indicator]):
        self.ips: dict[str, Indicator] = {}
        self.nets: list[tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, Indicator]] = []
        for r in rows:
            if r.kind == "ip":
                self.ips.setdefault(r.value, r)
            elif r.kind == "cidr":
                try:
                    self.nets.append((ipaddress.ip_network(r.value), r))
                except ValueError:
                    continue

    @classmethod
    def load(cls, db: Session) -> "Matcher":
        return cls(db.execute(select(Indicator).where(Indicator.kind.in_(("ip", "cidr")))).scalars())

    def __bool__(self) -> bool:
        return bool(self.ips or self.nets)

    def match(self, value: str | None) -> Indicator | None:
        if not value:
            return None
        try:
            ip = ipaddress.ip_address(value.strip())
        except ValueError:
            return None
        hit = self.ips.get(str(ip))
        if hit:
            return hit
        return next((r for net, r in self.nets if ip.version == net.version and ip in net), None)


def matched_alerts(db: Session, since: datetime, limit: int = 50) -> list[dict]:
    """Source addresses seen in alerts since `since` that are on an indicator list, busiest first."""
    m = Matcher.load(db)
    if not m:
        return []
    rows = db.execute(select(Alert.src_ip, func.count(), func.max(Alert.ts),
                             func.count(func.distinct(Alert.agent_name)), func.max(Alert.level))
                      .where(Alert.ts >= since, Alert.src_ip.is_not(None)).group_by(Alert.src_ip)).all()
    out = []
    for ip, n, last, hosts, level in rows:
        ind = m.match(ip)
        if ind:
            out.append({"ip": ip, "alerts": n, "hosts": hosts, "last": last, "max_level": level,
                        "indicator": ind.value, "source": SOURCE_NAMES.get(ind.source, ind.source),
                        "description": ind.description, "severity": ind.severity})
    out.sort(key=lambda r: (-r["alerts"], r["ip"]))
    return out[:limit]


def counts(db: Session) -> dict[str, int]:
    return {SOURCE_NAMES.get(s, s): n for s, n in
            db.execute(select(Indicator.source, func.count()).group_by(Indicator.source)).all()}
