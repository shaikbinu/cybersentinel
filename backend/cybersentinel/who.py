"""Who is behind an internal address: computer name, last user, and the protection on it.

Built once per verdict pass from what the console already holds: SentinelOne agents (management and interface
addresses, last logged-in user), Wazuh agents, the FortiGate SSL VPN tunnel list (tunnel address -> VPN user) and the
domain controllers (DNS servers). Addresses change (DHCP), so an answer is "seen with this address recently"."""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session


@dataclass
class Host:
    ip: str
    names: set[str] = field(default_factory=set)
    users: set[str] = field(default_factory=set)
    agents: set[str] = field(default_factory=set)         # sentinelone, wazuh
    vpn_user: str | None = None
    dns_server: bool = False

    def label(self) -> str:
        bits = []
        if self.names:
            bits.append("/".join(sorted(self.names)[:2]))
        if self.vpn_user:
            bits.append(f"VPN user {self.vpn_user}")
        elif self.users:
            bits.append(f"last user {sorted(self.users)[0]}")
        if self.dns_server:
            bits.append("DNS server")
        return ", ".join(bits) or "not known to any agent"


class Directory:
    def __init__(self, hosts: dict[str, Host], names: dict[str, set[str]]):
        self.hosts, self.names = hosts, names

    def get(self, ip: str | None) -> Host:
        return self.hosts.get(ip or "") or Host(ip=ip or "")

    def ips_of(self, name: str) -> set[str]:
        return self.names.get((name or "").split(".")[0].lower(), set())

    @classmethod
    def load(cls, db: Session, now: datetime | None = None) -> "Directory":
        from .models import ConnectorStatus, Endpoint
        from .ndr_findings import dns_servers
        now = now or datetime.now(UTC)
        hosts: dict[str, Host] = {}
        names: dict[str, set[str]] = {}

        def add(ip: str | None, name: str | None = None, user: str | None = None,
                agent: str | None = None) -> Host | None:
            if not ip:
                return None
            h = hosts.setdefault(ip, Host(ip=ip))
            if name:
                h.names.add(name)
                names.setdefault(name.split(".")[0].lower(), set()).add(ip)
            if user:
                h.users.add(user)
            if agent:
                h.agents.add(agent)
            return h
        recent = now - timedelta(days=14)
        for e in db.execute(select(Endpoint).where((Endpoint.last_seen.is_(None)) | (Endpoint.last_seen >= recent))
                            ).scalars():
            d = e.details or {}
            for ip in {e.ip, *(d.get("ips") or [])}:
                add(ip, e.name, d.get("last_user"), e.source)
        st = ConnectorStatus.find(db, "fortigate")
        for v in (((st.detail or {}).get("snapshot") or {}).get("ssl_vpn") or []) if st else []:
            h = add(v.get("tunnel_ip"))
            if h is not None:
                h.vpn_user = v.get("user")
        for ip in dns_servers(db):
            h = add(ip)
            if h is not None:
                h.dns_server = True
        return cls(hosts, names)
