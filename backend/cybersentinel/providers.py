# ruff: noqa: E501  (service URLs and result text)
"""Outside threat-intelligence services, called only by the cs-intel worker through the egress proxy.

Each service gets exactly one indicator value per lookup (never logs or incident text). Answers are untrusted:
only a few numbers and short cleaned strings are kept, and nothing in them is treated as markup or instructions.
"""

import json
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .config import get_settings
from .feeds import USER_AGENT, clean

MAX_BYTES = 10 * 1024 * 1024


class ServiceError(RuntimeError):
    pass


def http(method: str, url: str, headers: dict | None = None, body: bytes | None = None,
         max_bytes: int = MAX_BYTES) -> tuple[int, bytes]:
    status, data, _ = http_with_headers(method, url, headers, body, max_bytes)
    return status, data


def http_with_headers(method: str, url: str, headers: dict | None = None, body: bytes | None = None,
                      max_bytes: int = MAX_BYTES) -> tuple[int, bytes, dict]:
    """Like http(), also returning the response headers (lower-case names), for APIs that page by header."""
    s = get_settings()
    proxy = s.egress_proxy
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"https": proxy, "http": proxy} if proxy else {}))
    if not url.startswith("https://"):
        raise ServiceError("only https URLs are used")
    req = urllib.request.Request(url, method=method, data=body,  # noqa: S310 (https only, checked above)
                                 headers={"User-Agent": USER_AGENT, "Accept": "application/json", **(headers or {})})
    try:
        with opener.open(req, timeout=60) as r:  # noqa: S310
            data = r.read(max_bytes + 1)
            status = r.status
            hdrs = {k.lower(): v for k, v in r.headers.items()}
    except urllib.error.HTTPError as e:
        data, status, hdrs = e.read(64 * 1024), e.code, {k.lower(): v for k, v in (e.headers or {}).items()}
    except urllib.error.URLError as e:
        raise ServiceError(f"not reachable ({e.reason}); is the host approved on the egress proxy?") from None
    if len(data) > max_bytes:
        raise ServiceError("answer larger than the size limit")
    return status, data, hdrs


def _json(status: int, data: bytes, service: str, ok: tuple[int, ...] = (200,)) -> dict:
    if status in (401, 403):
        raise ServiceError(f"{service} refused the API key ({status})")
    if status == 429:
        raise ServiceError(f"{service} rate limit reached (429)")
    if status not in ok:
        raise ServiceError(f"{service} answered {status}")
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        raise ServiceError(f"{service} sent an answer that is not JSON") from None
    return doc if isinstance(doc, dict) else {"data": doc}


def _verdict(malicious: int, suspicious: int = 0, seen: bool = True) -> str:
    if malicious > 0:
        return "malicious"
    if suspicious > 0:
        return "suspicious"
    return "clean" if seen else "unknown"


# -- VirusTotal (API v3) ----------------------------------------------------------------------------------------
VT = "https://www.virustotal.com/api/v3"
_VT_PATH = {"ip": "ip_addresses", "domain": "domains", "sha256": "files", "md5": "files"}
_VT_GUI = {"ip": "ip-address", "domain": "domain", "sha256": "file", "md5": "file"}


def vt_lookup(creds: dict, kind: str, value: str) -> dict:
    status, data = http("GET", f"{VT}/{_VT_PATH[kind]}/{urllib.parse.quote(value, safe='')}",
                        {"x-apikey": creds.get("api_key", "")})
    link = f"https://www.virustotal.com/gui/{_VT_GUI[kind]}/{urllib.parse.quote(value, safe='')}"
    if status == 404:
        return {"verdict": "unknown", "summary": "Not known to VirusTotal", "link": link}
    attrs = (_json(status, data, "VirusTotal").get("data") or {}).get("attributes") or {}
    st = attrs.get("last_analysis_stats") or {}
    mal, sus = int(st.get("malicious") or 0), int(st.get("suspicious") or 0)
    total = sum(int(v or 0) for v in st.values() if isinstance(v, int))
    extra = []
    if attrs.get("meaningful_name"):
        extra.append(clean(attrs["meaningful_name"], 60))
    if attrs.get("as_owner"):
        extra.append(clean(attrs["as_owner"], 60))
    if attrs.get("country"):
        extra.append(clean(attrs["country"], 4))
    summary = f"{mal} of {total} vendors flag it as malicious" + (f", {sus} suspicious" if sus else "")
    if extra:
        summary += " · " + " · ".join(extra)
    return {"verdict": _verdict(mal, sus, total > 0), "summary": summary, "link": link,
            "details": {"malicious": mal, "suspicious": sus, "engines": total,
                        "reputation": attrs.get("reputation") if isinstance(attrs.get("reputation"), int) else None}}


def vt_test(creds: dict, settings: dict) -> str:
    vt_lookup(creds, "ip", "8.8.8.8")
    return "API key accepted (looked up 8.8.8.8)"


# -- AlienVault OTX ---------------------------------------------------------------------------------------------
OTX = "https://otx.alienvault.com/api/v1"


def _otx_section(kind: str, value: str) -> str:
    if kind == "ip":
        return f"indicators/{'IPv6' if ':' in value else 'IPv4'}/{value}/general"
    return f"indicators/{'domain' if kind == 'domain' else 'file'}/{urllib.parse.quote(value, safe='')}/general"


def otx_lookup(creds: dict, kind: str, value: str) -> dict:
    status, data = http("GET", f"{OTX}/{_otx_section(kind, value)}", {"X-OTX-API-KEY": creds.get("api_key", "")})
    link = f"https://otx.alienvault.com/indicator/{'ip' if kind == 'ip' else 'domain' if kind == 'domain' else 'file'}/{urllib.parse.quote(value, safe='')}"
    if status == 404:
        return {"verdict": "unknown", "summary": "Not known to OTX", "link": link}
    doc = _json(status, data, "OTX")
    info = doc.get("pulse_info") or {}
    count = int(info.get("count") or 0)
    names = [clean(p.get("name"), 80) for p in (info.get("pulses") or [])[:3] if isinstance(p, dict)]
    summary = f"In {count} community pulse{'s' if count != 1 else ''}" + (": " + "; ".join(n for n in names if n) if names else "")
    return {"verdict": "suspicious" if count else "unknown", "summary": clean(summary, 300), "link": link,
            "details": {"pulses": count}}


def otx_test(creds: dict, settings: dict) -> str:
    status, data = http("GET", f"{OTX}/users/me", {"X-OTX-API-KEY": creds.get("api_key", "")})
    me = _json(status, data, "OTX")
    return f"API key accepted (account {clean(me.get('username'), 40) or 'OK'})"


_OTX_TYPES = {"IPv4": "ip", "IPv6": "ip", "domain": "domain", "hostname": "domain", "FileHash-SHA256": "sha256",
              "FileHash-MD5": "md5", "CIDR": "cidr"}


def otx_feed(creds: dict, settings: dict, since: str) -> list[tuple[str, str, str]]:
    """(kind, value, description) from pulses the account subscribes to, modified since `since` (ISO time)."""
    out = []
    for page in range(1, 21):
        q = urllib.parse.urlencode({"modified_since": since, "limit": 50, "page": page})
        status, data = http("GET", f"{OTX}/pulses/subscribed?{q}", {"X-OTX-API-KEY": creds.get("api_key", "")},
                            max_bytes=25 * 1024 * 1024)
        doc = _json(status, data, "OTX")
        for p in doc.get("results") or []:
            name = clean(p.get("name"), 120)
            for i in (p.get("indicators") or [])[:5000]:
                kind = _OTX_TYPES.get(str(i.get("type")))
                if kind:
                    out.append((kind, str(i.get("indicator") or ""), f"OTX pulse: {name}"))
        if not doc.get("next"):
            break
    return out


# -- AbuseIPDB (API v2) -----------------------------------------------------------------------------------------
ABUSEIPDB = "https://api.abuseipdb.com/api/v2"


def abuseipdb_lookup(creds: dict, kind: str, value: str) -> dict:
    q = urllib.parse.urlencode({"ipAddress": value, "maxAgeInDays": 90})
    status, data = http("GET", f"{ABUSEIPDB}/check?{q}", {"Key": creds.get("api_key", "")})
    d = _json(status, data, "AbuseIPDB").get("data") or {}
    score, reports = int(d.get("abuseConfidenceScore") or 0), int(d.get("totalReports") or 0)
    extra = " · ".join(x for x in (clean(d.get("isp"), 60), clean(d.get("countryCode"), 4),
                                   clean(d.get("usageType"), 40)) if x)
    verdict = "malicious" if score >= 75 else "suspicious" if score >= 25 else "clean" if reports == 0 else "unknown"
    return {"verdict": verdict, "summary": clean(f"Abuse confidence {score}%, {reports} reports in 90 days"
                                                 + (f" · {extra}" if extra else ""), 300),
            "link": f"https://www.abuseipdb.com/check/{value}",
            "details": {"score": score, "reports": reports, "whitelisted": bool(d.get("isWhitelisted"))}}


def abuseipdb_test(creds: dict, settings: dict) -> str:
    abuseipdb_lookup(creds, "ip", "8.8.8.8")
    return "API key accepted (looked up 8.8.8.8)"


def abuseipdb_feed(creds: dict, settings: dict, since: str) -> list[tuple[str, str, str]]:
    q = urllib.parse.urlencode({"confidenceMinimum": 100, "limit": 10000})
    status, data = http("GET", f"{ABUSEIPDB}/blacklist?{q}", {"Key": creds.get("api_key", "")},
                        max_bytes=25 * 1024 * 1024)
    return [("ip", str(e.get("ipAddress") or ""), "AbuseIPDB blocklist (confidence 100)")
            for e in (_json(status, data, "AbuseIPDB").get("data") or []) if isinstance(e, dict)]


# -- abuse.ch (ThreatFox, MalwareBazaar, URLhaus) ---------------------------------------------------------------
THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
URLHAUS = "https://urlhaus-api.abuse.ch/v1/host/"


def _abusech(url: str, creds: dict, payload: dict, form: bool = False) -> dict:
    if form:
        body, ctype = urllib.parse.urlencode(payload).encode(), "application/x-www-form-urlencoded"
    else:
        body, ctype = json.dumps(payload).encode(), "application/json"
    status, data = http("POST", url, {"Auth-Key": creds.get("auth_key", ""), "Content-Type": ctype}, body)
    return _json(status, data, "abuse.ch")


def abusech_lookup(creds: dict, kind: str, value: str) -> dict:
    hits = []
    if kind in ("sha256", "md5"):
        tf = _abusech(THREATFOX, creds, {"query": "search_hash", "hash": value})
        mb = _abusech(BAZAAR, creds, {"query": "get_info", "hash": value}, form=True)
        if mb.get("query_status") == "ok" and mb.get("data"):
            d = mb["data"][0] if isinstance(mb["data"], list) else {}
            hits.append(f"MalwareBazaar sample: {clean(d.get('signature'), 60) or 'unclassified'} "
                        f"({clean(d.get('file_type'), 20)})")
        link = f"https://bazaar.abuse.ch/sample/{value}/" if mb.get("query_status") == "ok" else None
    else:
        tf = _abusech(THREATFOX, creds, {"query": "search_ioc", "search_term": value, "exact_match": True})
        uh = _abusech(URLHAUS, creds, {"host": value}, form=True)
        if uh.get("query_status") == "ok":
            hits.append(f"URLhaus: {int(uh.get('url_count') or 0)} malware URLs on this host")
        link = f"https://urlhaus.abuse.ch/host/{value}/" if uh.get("query_status") == "ok" else None
    if tf.get("query_status") == "ok" and isinstance(tf.get("data"), list) and tf["data"]:
        d = tf["data"][0]
        hits.insert(0, f"ThreatFox: {clean(d.get('malware_printable'), 60)} {clean(d.get('threat_type'), 40)}"
                       f" (confidence {clean(d.get('confidence_level'), 4)}%)")
        link = link or f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{urllib.parse.quote(value, safe='')}"
    return {"verdict": "malicious" if hits else "unknown",
            "summary": clean("; ".join(hits) if hits else "Not listed by ThreatFox, MalwareBazaar or URLhaus", 300),
            "link": link, "details": {"listed": len(hits)}}


def abusech_test(creds: dict, settings: dict) -> str:
    doc = _abusech(THREATFOX, creds, {"query": "get_iocs", "days": 1})
    if doc.get("query_status") not in ("ok", "no_result"):
        raise ServiceError(f"abuse.ch: {clean(doc.get('query_status'), 60)}")
    return f"Auth-Key accepted ({len(doc.get('data') or [])} ThreatFox indicators in the last day)"


_TF_TYPES = {"ip:port": "ip", "domain": "domain", "sha256_hash": "sha256", "md5_hash": "md5"}


def abusech_feed(creds: dict, settings: dict, since: str) -> list[tuple[str, str, str]]:
    doc = _abusech(THREATFOX, creds, {"query": "get_iocs", "days": 1})
    out = []
    for d in doc.get("data") or [] if isinstance(doc.get("data"), list) else []:
        kind = _TF_TYPES.get(str(d.get("ioc_type")))
        if not kind:
            continue
        value = str(d.get("ioc") or "")
        if kind == "ip":
            value = value.rsplit(":", 1)[0].strip("[]")
        out.append((kind, value, f"ThreatFox: {clean(d.get('malware_printable'), 60)} {clean(d.get('threat_type'), 40)}"))
    return out


# -- Generic indicator feed -------------------------------------------------------------------------------------
def feed_fetch(creds: dict, settings: dict) -> bytes:
    headers = {"Accept": "*/*"}
    if settings.get("header_name") and creds.get("header_value"):
        headers[str(settings["header_name"])] = creds["header_value"]
    status, data = http("GET", str(settings.get("url") or ""), headers, max_bytes=25 * 1024 * 1024)
    if status in (401, 403):
        raise ServiceError(f"the feed refused the request ({status})")
    if status != 200:
        raise ServiceError(f"the feed answered {status}")
    return data


def parse_list(text: str, settings: dict) -> list[tuple[str, str, str]]:
    import csv
    import io
    want = settings.get("indicator_type") or "auto"
    col = max(1, int(settings.get("column") or 1)) - 1
    rows: Any
    if settings.get("format") == "csv":
        rows = (r[col] if len(r) > col else "" for r in csv.reader(io.StringIO(text)))
    else:
        rows = (line.split()[0] if line.split() else "" for line in text.splitlines())
    out = []
    for v in rows:
        v = v.strip().strip('"')
        if not v or v.startswith(("#", ";", "//")):
            continue
        out.append((want, v, ""))
    return out


def feed_test(creds: dict, settings: dict) -> str:
    items = parse_list(feed_fetch(creds, settings).decode("utf-8", "replace"), settings)
    return f"Feed downloaded: {len(items)} entries"


# -- Advisory feeds (RSS 2.0 / Atom) -----------------------------------------------------------------------------
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_TAG = re.compile(r"<[^>]{0,2000}>")


def _text(el, *names: str) -> str:
    for n in names:
        for child in el:
            if child.tag.rsplit("}", 1)[-1] == n:
                if n == "link" and child.get("href"):
                    return child.get("href") or ""
                return "".join(child.itertext())
    return ""


def _when(value: str):
    from datetime import UTC, datetime
    from email.utils import parsedate_to_datetime
    v = (value or "").strip()
    for parse in (parsedate_to_datetime, lambda x: datetime.fromisoformat(x.replace("Z", "+00:00"))):
        try:
            dt = parse(v)
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except (TypeError, ValueError, IndexError):
            continue
    return datetime.now(UTC)


def parse_advisories(data: bytes, source: str, severity: str, limit: int = 200) -> list[dict]:
    """Items of an RSS or Atom feed as feed items. Untrusted XML: documents with a DOCTYPE or entities are refused
    (no entity expansion), markup in text is removed and every field is length-limited."""
    import hashlib
    import xml.etree.ElementTree as ET  # noqa: S405 (DOCTYPE/ENTITY refused below, so no entity expansion)
    head = data[:4096].lower()
    if b"<!doctype" in head or b"<!entity" in data.lower():
        raise ServiceError("the feed uses a DOCTYPE or entities, which are refused")
    try:
        root = ET.fromstring(data)  # noqa: S314 (see above)
    except ET.ParseError as e:
        raise ServiceError(f"the feed is not valid RSS or Atom XML ({e})") from None
    entries = [el for el in root.iter() if el.tag.rsplit("}", 1)[-1] in ("item", "entry")]
    out = []
    for el in entries[:limit]:
        title = clean(_TAG.sub(" ", _text(el, "title")), 300)
        if not title:
            continue
        summary = clean(_TAG.sub(" ", _text(el, "description", "summary", "content")), 1000)
        link = _text(el, "link").strip()
        link = link if link.startswith("https://") and len(link) <= 500 else None
        cves = sorted(set(_CVE.findall(f"{title} {summary}")))
        guid = _text(el, "guid", "id") or link or title
        out.append({"source": source, "external_id": hashlib.sha256(guid.encode()).hexdigest()[:64],
                    "title": title if not cves or cves[0] in title else clean(f"{title} ({', '.join(cves[:3])})", 300),
                    "summary": summary or None, "severity": severity, "exploited": False,
                    "published_at": _when(_text(el, "pubDate", "published", "updated", "date")), "url": link})
    return out


def advisory_test(creds: dict, settings: dict) -> str:
    items = parse_advisories(feed_fetch(creds, settings), "test", "info")
    return f"Feed downloaded: {len(items)} advisories"


LOOKUP = {"virustotal": vt_lookup, "otx": otx_lookup, "abuseipdb": abuseipdb_lookup, "abusech": abusech_lookup}
TEST = {"virustotal": vt_test, "otx": otx_test, "abuseipdb": abuseipdb_test, "abusech": abusech_test,
        "feed": feed_test, "advisory_feed": advisory_test}
FEED = {"otx": otx_feed, "abuseipdb": abuseipdb_feed, "abusech": abusech_feed}

