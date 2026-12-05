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
SOURCE_NAMES = {"feodo": "abuse.ch Feodo Tracker", "spamhaus_drop": "Spamhaus DROP", "misp": "MISP"}


def source_names(db: Session) -> dict[str, str]:
    """Display names of indicator sources, including integrations added on the Integrations page."""
    from . import integrations as ig
    names = dict(SOURCE_NAMES)
    for r in ig.added(db):
        names[r.name] = r.label or (ig.BY_NAME[r.template].label if r.template in ig.BY_NAME else r.name)
    return names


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


MISP_TYPES = {"ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "domain", "sha256": "sha256",
              "md5": "md5"}
_HEX = {"sha256": 64, "md5": 32}


def parse_misp(doc: dict) -> list[dict]:
    """Attributes from MISP /attributes/restSearch (IDS-flagged only), as indicators."""
    attrs = ((doc or {}).get("response") or {}).get("Attribute") or []
    out, seen = [], set()
    for a in attrs:
        kind = MISP_TYPES.get(str(a.get("type")))
        value = clean(a.get("value"), 300).lower()
        if not kind or not value or not a.get("to_ids", True):
            continue
        if kind == "ip":
            try:
                net = ipaddress.ip_network(value, strict=False)
            except ValueError:
                continue
            if _internal(net):
                continue
            kind, value = ("ip", str(net.network_address)) if net.num_addresses == 1 else ("cidr", str(net))
        elif kind in _HEX and (len(value) != _HEX[kind] or any(c not in "0123456789abcdef" for c in value)):
            continue
        elif kind == "domain" and ("." not in value or " " in value):
            continue
        if (kind, value) in seen:
            continue
        seen.add((kind, value))
        info = clean(((a.get("Event") or {}).get("info")) or a.get("comment"), 200)
        out.append({"source": "misp", "kind": kind, "value": value, "severity": "high",
                    "description": clean(f"MISP: {info}" if info else "MISP indicator", 300)})
    return out


def misp_available() -> bool:
    """MISP is optional (step 32). Skip it quietly until its web container exists on the network."""
    import socket
    import urllib.parse

    from .config import get_settings
    s = get_settings()
    if not s.misp_url or not s.misp_key_file:
        return False
    try:
        with open(s.misp_key_file) as f:
            if not f.read().strip():
                return False
        socket.getaddrinfo(urllib.parse.urlparse(s.misp_url).hostname, None)
    except OSError:
        return False
    return True


def fetch_misp(days: int = 30) -> list[dict]:
    import urllib.request

    from .config import get_settings
    s = get_settings()
    with open(s.misp_key_file) as f:
        key = f.read().strip()
    body = json.dumps({"returnFormat": "json", "type": list(MISP_TYPES), "to_ids": 1, "last": f"{days}d",
                       "limit": 50000, "page": 1, "includeEventTags": 0}).encode()
    req = urllib.request.Request(s.misp_url.rstrip("/") + "/attributes/restSearch", data=body, method="POST",  # noqa: S310
                                 headers={"Authorization": key, "Accept": "application/json",
                                          "Content-Type": "application/json"})
    # Internal network only: never through the egress proxy.
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=120) as r:  # noqa: S310
        raw = r.read(50 * 1024 * 1024 + 1)
    if len(raw) > 50 * 1024 * 1024:
        raise ValueError("MISP answer larger than the size limit")
    return parse_misp(json.loads(raw))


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

    def __init__(self, rows: Iterable[Indicator], names: dict[str, str] | None = None):
        self.names = names or SOURCE_NAMES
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
        return cls(db.execute(select(Indicator).where(Indicator.kind.in_(("ip", "cidr")))).scalars(), source_names(db))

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
    names = source_names(db)
    rows = db.execute(select(Alert.src_ip, func.count(), func.max(Alert.ts),
                             func.count(func.distinct(Alert.agent_name)), func.max(Alert.level))
                      .where(Alert.ts >= since, Alert.src_ip.is_not(None)).group_by(Alert.src_ip)).all()
    out = []
    for ip, n, last, hosts, level in rows:
        ind = m.match(ip)
        if ind:
            out.append({"ip": ip, "alerts": n, "hosts": hosts, "last": last, "max_level": level,
                        "indicator": ind.value, "source": names.get(ind.source, ind.source),
                        "description": ind.description, "severity": ind.severity})
    out.sort(key=lambda r: (-r["alerts"], r["ip"]))
    return out[:limit]


def counts(db: Session) -> dict[str, int]:
    names = source_names(db)
    return {names.get(s, s): n for s, n in
            db.execute(select(Indicator.source, func.count()).group_by(Indicator.source)).all()}
