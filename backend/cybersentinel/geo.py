"""Offline country lookup for the attack map: an internet address or a country name/code to an ISO country.

Everything is read from files shipped with the platform (data/README.md): no address leaves the platform.
"""

import bisect
import gzip
import ipaddress
import json
import re
from array import array
from functools import cache
from pathlib import Path

DATA = Path(__file__).parent / "data"


@cache
def countries() -> dict[str, dict]:
    """ISO alpha-2 code -> {a2, n3, name, lat, lon}."""
    rows = json.loads((DATA / "countries.json").read_text())["countries"]
    return {r["a2"]: {k: r[k] for k in ("a2", "n3", "name", "lat", "lon")} for r in rows}


def _key(s: str) -> str:
    return re.sub(r"[^a-z]", "", s.lower())


@cache
def _names() -> dict[str, str]:
    rows = json.loads((DATA / "countries.json").read_text())["countries"]
    out: dict[str, str] = {}
    for r in rows:
        for n in (r["name"], *r["aka"]):
            out.setdefault(_key(n), r["a2"])
    return out


@cache
def _ranges() -> tuple[array, list[str]]:
    starts, codes, pos = array("L"), [], 0
    with gzip.open(DATA / "geoip-v4.txt.gz", "rt") as f:
        for line in f:
            delta, code = line.rstrip("\n").split(",")
            pos += int(delta, 16)
            starts.append(pos)
            codes.append(code)
    return starts, codes


def code_of(value: str | None) -> str | None:
    """A country as the sources write it ("AE", "Russian Federation", "Korea, Republic of") -> ISO alpha-2."""
    v = (value or "").strip()
    if not v or v.lower() in ("reserved", "unknown", "n/a", "-"):
        return None
    if len(v) == 2 and v.upper() in countries():
        return v.upper()
    return _names().get(_key(v))


def public(ip: str | None) -> bool:
    try:
        return bool(ip) and ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def country_of_ip(ip: str | None) -> str | None:
    """ISO alpha-2 of a public IPv4 address, or None (private, IPv6, unassigned or not valid)."""
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return None
    if a.version != 4 or not a.is_global:
        return None
    starts, codes = _ranges()
    i = bisect.bisect_right(starts, int(a)) - 1
    code = codes[i] if i >= 0 else "ZZ"
    return code if code in countries() else None
