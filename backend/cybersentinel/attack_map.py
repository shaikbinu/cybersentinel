"""Where attacks come from: internet sources of the last 24 hours by country, for the dashboard map.

Sources (only addresses on the internet, never internal ones):
- FortiGate: SSL VPN and administrator login failures, IPS and anomaly (DoS) detections;
- Microsoft 365: failed and risky sign-ins;
- Clear NDR, Wazuh and SentinelOne alerts whose source is an internet address;
- FortiGate denied traffic of the last hour (top source countries the firewall itself reports).
The country comes from the source itself when it gives one (FortiGate srccountry, Microsoft 365 countryOrRegion),
otherwise from the offline address database (geo.py). Nothing is looked up outside the platform.
"""

from collections import defaultdict
from datetime import datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from . import geo
from .models import Alert, ConnectorStatus

WINDOW = timedelta(hours=24)
MAX_GROUPS = 20000

CATEGORIES = {"vpn": "VPN sign-in failures", "m365": "Microsoft 365 sign-ins", "ips": "Intrusion attempts",
              "admin": "Firewall admin logins", "network": "Network sensor", "endpoint": "Endpoint alerts",
              "denied": "Blocked by firewall (last hour)"}


def _category(source: str, groups: list[str]) -> str | None:
    g = set(groups or [])
    if source == "fortigate":
        if "vpn" in g and "authentication_failed" in g:
            return "vpn"
        if "ips" in g or "dos" in g:
            return "ips"
        if "admin" in g and "authentication_failed" in g or "admin_login" in g:
            return "admin"
        return None
    if source == "m365":
        return "m365" if g & {"signin", "identity_risk"} else None
    if source == "clear_ndr":
        return "network"
    if source in ("wazuh", "sentinelone"):
        return "endpoint"
    return None


def build(db: Session, now: datetime) -> dict:
    since = now - WINDOW
    country_col = func.coalesce(Alert.raw["srccountry"].astext, Alert.raw["country"].astext)
    rows = db.execute(
        select(Alert.source, Alert.rule_groups, Alert.src_ip, country_col, func.count())
        .where(Alert.ts >= since, Alert.src_ip.is_not(None), Alert.rule_id != "fgt-vpn-login",   # routine VPN login
               Alert.source.in_(("fortigate", "m365", "clear_ndr", "wazuh", "sentinelone")))
        .group_by(Alert.source, Alert.rule_groups, Alert.src_ip, country_col)
        .limit(MAX_GROUPS)).all()
    per: dict[str, dict] = defaultdict(lambda: {"count": 0, "by": defaultdict(int), "ips": set()})
    unknown = total = 0
    for source, groups, ip, country, n in rows:
        cat = _category(source, groups)
        if cat is None or not geo.public(ip):
            continue
        code = geo.code_of(country) or geo.country_of_ip(ip)
        total += n
        if code is None:
            unknown += n
            continue
        c = per[code]
        c["count"] += n
        c["by"][cat] += n
        c["ips"].add(ip)
    st = ConnectorStatus.find(db, "fortigate")
    denied = (((st.detail or {}).get("snapshot") or {}).get("denied") or {}) if st else {}
    for row in denied.get("source_countries") or []:
        code = geo.code_of(row.get("value"))
        n = int(row.get("count") or 0)
        if code and n:
            per[code]["count"] += n
            per[code]["by"]["denied"] += n
            total += n
    names = geo.countries()
    out = []
    for code, c in per.items():
        info = names.get(code)
        if not info:
            continue
        out.append({"code": code, "n3": info["n3"], "label": info["name"], "lat": info["lat"], "lon": info["lon"],
                    "count": c["count"], "addresses": len(c["ips"]),
                    "by": {CATEGORIES[k]: v for k, v in sorted(c["by"].items(), key=lambda kv: -kv[1])}})
    out.sort(key=lambda r: -r["count"])
    return {"hours": int(WINDOW.total_seconds() // 3600), "total": total, "unknown": unknown,
            "countries": out[:60]}
