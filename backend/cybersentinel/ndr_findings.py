"""Findings from Clear NDR (Suricata) detections worth an analyst's look, one per internal host and kind.

Informational Suricata signatures are too noisy to open incidents; grouped per host over the last 7 days they say
which computer to check and why. Kinds (signature text, Emerging Threats naming):
  NET-11 TOR (.onion) lookups                         high
  NET-12 dynamic DNS lookups (DynDNS, DuckDNS, ...)   medium   often used for malware command and control
  NET-13 executables, scripts or DLLs over SMB         medium   possible lateral movement; skipped when every
                                                                destination is a domain controller (logon scripts)
  NET-14 external IP address lookups                  low      malware checks its public address; many apps too
  NET-15 AI service lookups (OpenAI and the like)     low      policy: data sent to AI services outside IT's control
  NET-16 lookups of domains in abused top-level domains (.cc, .to, .icu, .world, ...)  low

DNS servers forward their clients' queries, so Suricata sees the DNS server (here the domain controllers) as the
source of the outside lookup. The client's own query to the DNS server is usually seen too and is reported under the
client; a lookup seen only from the DNS server is reported once for the server, with that limitation stated.
"""

from collections import defaultdict
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

WINDOW = timedelta(days=7)

KINDS = {
    "NET-11": ("high", "TOR hidden-service lookups",
               "Find the program on this computer that looks up .onion names (TOR browser, a proxy, or malware that "
               "uses TOR to hide its control server). Remove it unless the business needs it; if nobody installed "
               "it, scan the computer with SentinelOne and treat it as possibly compromised."),
    "NET-12": ("medium", "Dynamic DNS lookups",
               "Dynamic DNS names (ddns.net, duckdns.org and similar) are free and are often used by malware and "
               "remote-access tools to find their control server. Find which program makes the lookups (DNS client "
               "logs or SentinelOne Deep Visibility on the host); allow it if it is a known business service, "
               "otherwise remove it and scan the host. Consider blocking dynamic DNS categories on the firewall."),
    "NET-13": ("medium", "Executables, scripts or DLLs copied over SMB",
               "Programs, .bat scripts or DLLs opened over file sharing to other computers can be software deployment "
               "or an attacker spreading tools (lateral movement). Confirm with IT that this host deploys software "
               "or runs admin scripts to the listed destinations; if not, isolate it and investigate. Workstations "
               "should not reach other workstations' admin shares: block SMB between workstations on the firewall."),
    "NET-14": ("low", "External IP address lookups",
               "Malware often checks the public IP address it is behind (ipinfo.io, ipapi.co and similar). Many "
               "legitimate programs do too: if this host repeats it with other findings, check it with SentinelOne."),
    "NET-15": ("low", "AI service use",
               "This computer contacts AI services such as the OpenAI API. Make sure this is an approved use and "
               "that no patient, staff or confidential data is sent; if AI use is not allowed, block it on the web "
               "filter and tell the user."),
    "NET-16": ("low", "Lookups of rarely legitimate top-level domains",
               "Domains under .cc, .to, .icu, .world and similar are cheap and widely abused. Check the domain names "
               "in the events on Network Security; block them on the firewall if they are not business sites."),
}


def kind_of(signature: str) -> str | None:
    s = signature.lower()
    if ".onion" in s or " tor " in f" {s} ":
        return "NET-11"
    if "dyn_dns" in s or "dyndns" in s or "dynamic_dns" in s or "duckdns" in s or "no-ip" in s:
        return "NET-12"
    if "smb" in s and any(x in s for x in ("executable", ".bat", "dll", ".ps1", "script")):
        return "NET-13"
    if "external ip lookup" in s or "ip lookup domain" in s or "ip check" in s:
        return "NET-14"
    if any(x in s for x in ("openai", "chatgpt", "anthropic", "claude.ai", "deepseek", "gemini", "ai api",
                            "copilot", "perplexity")):
        return "NET-15"
    if "dns query for ." in s or "dns query to ." in s or "suspicious ." in s:
        return "NET-16"
    return None


def dns_servers(db: Session) -> set[str]:
    """Internal DNS servers: the domain controllers known to the AD module."""
    from .connectors import ad
    try:
        return set(ad.wanted_dcs(db))
    except Exception:  # noqa: BLE001 (no AD module configured)
        return set()


def findings(db: Session, now: datetime | None = None) -> list[dict]:
    from .incidents import _private
    from .models import Alert
    now = now or datetime.now(UTC)
    dns = dns_servers(db)
    groups: dict[tuple[str, str], dict] = {}
    rows = db.execute(select(Alert.src_ip, Alert.rule_description, Alert.ts, Alert.raw)
                      .where(Alert.source == "clear_ndr", Alert.ts >= now - WINDOW, Alert.src_ip.is_not(None))
                      .order_by(Alert.ts.desc()).limit(50000)).all()
    for src, sig, ts, raw in rows:
        code = kind_of(sig or "")
        if not code or not _private(src):
            continue
        g = groups.setdefault((code, src), {"count": 0, "sigs": defaultdict(int), "dst": set(), "last": ts})
        g["count"] += 1
        g["sigs"][sig] += 1
        dst = (raw or {}).get("dest_ip")
        if dst:
            g["dst"].add(str(dst))
    out = []
    for (code, host), g in groups.items():
        sev, name, steps = KINDS[code]
        note = ""
        if code == "NET-13":
            others = g["dst"] - dns
            if not others:
                continue                        # only to domain controllers: logon scripts and Group Policy
            if len(others) >= 5:
                sev = "high"
            note = f"; to {len(others)} computer(s): {', '.join(sorted(others)[:4])}{'…' if len(others) > 4 else ''}"
        if host in dns and code in ("NET-11", "NET-12", "NET-14", "NET-15", "NET-16"):
            note = ("; this is a DNS server asking on behalf of its clients: the client is shown as its own "
                    "finding when the sensor sees its query, otherwise check the DNS server's query log")
            sev = "low" if sev != "high" else "medium"
        top = sorted(g["sigs"].items(), key=lambda x: -x[1])[:2]
        out.append({"code": code, "severity": sev, "category": "Network", "source": "Clear NDR", "subject": host,
                    "title": f"{name} from {host}: {g['count']} alert(s) in 7 days{note}",
                    "detail": [s for s, _ in top], "steps": steps, "seen": g["last"], "link": "/network"})
    return out
