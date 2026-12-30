"""Microsoft 365 mailbox and SharePoint / OneDrive activity (module 8, phase 2), read-only.

Source: the Office 365 Management Activity API (manage.office.com), content types Audit.Exchange and
Audit.SharePoint. The app needs the application permission ActivityFeed.Read (Office 365 Management APIs) with admin
consent. The API only delivers content to an app that has started a subscription for it: starting one is the only
call that is not a read, and it changes nothing in the tenant (it tells the API to collect audit content for this
app). Requests go through the egress proxy to manage.office.com after it is approved on the Integrations page.

Kept as alerts (everything else is dropped):
- Inbox rules that forward or redirect mail (outside the organisation: critical) or hide mail (delete, or move to
  RSS Feeds, Archive, Conversation History, Deleted Items, Junk): the classic signs of a taken-over mailbox.
- Mailbox forwarding (Set-Mailbox ForwardingSmtpAddress), transport rules that redirect or copy mail.
- Full access and Send As granted on a mailbox.
- SharePoint / OneDrive: "anyone" links, sharing with guests, malware detected in a file, mass download or mass
  delete by one account (200+ files in an hour).
"""

import hashlib
import json
import logging
import urllib.parse
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any

from ..feeds import clean
from ..providers import ServiceError, http_with_headers

log = logging.getLogger("cybersentinel.connectors.m365_activity")
MANAGE_HOST = "manage.office.com"
MANAGE = f"https://{MANAGE_HOST}/api/v1.0"
SCOPE = f"https://{MANAGE_HOST}/.default"
CONTENT_TYPES = ("Audit.Exchange", "Audit.SharePoint")
CHUNK = timedelta(hours=1)
WINDOW = timedelta(hours=24)       # the API lists at most 24 hours per request, up to 7 days back
MASS = 200                          # files per account per hour
MAX_BLOBS = 300
HIDE_FOLDERS = ("rss feeds", "rss subscriptions", "conversation history", "archive", "deleted items", "junk email",
                "junk")


class NotPermitted(RuntimeError):
    pass


class Unavailable(RuntimeError):
    """Microsoft answered 5xx or 429: try again later (with backoff)."""


def ms_error(data: bytes | None) -> str:
    """Microsoft's own error code and message from an error body, e.g. 'AF20023: The subscription was disabled'."""
    try:
        doc = json.loads(data or b"{}")
    except ValueError:
        return ""
    err = doc.get("error") if isinstance(doc, dict) else None
    if isinstance(err, dict):
        return clean(f"{err.get('code') or ''}: {err.get('message') or ''}".strip(": "), 240)
    if isinstance(doc, dict) and doc.get("Message"):
        return clean(str(doc["Message"]), 240)
    return ""


def _fail(status: int, data: bytes | None) -> RuntimeError:
    why = ms_error(data)
    if status in (401, 403):
        return NotPermitted(f"{status}: grant ActivityFeed.Read (Office 365 Management APIs) and admin consent"
                            + (f" ({why})" if why else ""))
    if status == 429 or status >= 500:
        return Unavailable(f"Microsoft answered {status}" + (f" ({why})" if why else "") + "; will retry")
    return RuntimeError(f"Management API answered {status}" + (f" ({why})" if why else ""))


def _sev(level: int) -> str:
    return "critical" if level >= 12 else "high" if level >= 8 else "medium" if level >= 5 else "low"


def _ts(v: Any) -> datetime | None:
    try:
        dt = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except ValueError:
        return None
    return (dt if dt.tzinfo else dt.replace(tzinfo=UTC)).astimezone(UTC)


def _get(token: str, url: str) -> tuple[Any, dict]:
    if not url.startswith(MANAGE + "/"):
        raise RuntimeError("unexpected Management API link")
    status, data, headers = http_with_headers("GET", url, {"Authorization": f"Bearer {token}"})
    if status != 200:
        raise _fail(status, data)
    try:
        return json.loads(data or b"null"), headers
    except ValueError:
        raise RuntimeError("Management API sent an answer that is not JSON") from None


def ensure_subscriptions(token: str, tenant: str, problems: dict | None = None) -> list[str]:
    """Start the subscriptions this connector reads (once; later calls see them enabled). Returns enabled types.
    When the list call fails with a Microsoft-side error the start calls are still tried (starting is idempotent)."""
    problems = problems if problems is not None else {}
    try:
        doc, _ = _get(token, f"{MANAGE}/{tenant}/activity/feed/subscriptions/list")
    except Unavailable as e:
        problems["list"] = str(e)
        doc = []
    on = {str(x.get("contentType")) for x in (doc or []) if isinstance(x, dict) and x.get("status") == "enabled"}
    for ct in CONTENT_TYPES:
        if ct in on:
            continue
        status, data, _ = http_with_headers("POST", f"{MANAGE}/{tenant}/activity/feed/subscriptions/start?"
                                            f"contentType={ct}", {"Authorization": f"Bearer {token}",
                                                                  "Content-Type": "application/json"}, b"")
        if status in (401, 403):
            raise _fail(status, data)
        if status == 200 or b"AF20024" in (data or b""):      # AF20024: already enabled
            on.add(ct)
        else:
            problems[ct] = str(_fail(status, data))
            log.warning("m365 activity: could not start %s: %s", ct, problems[ct])
    if not on and problems:
        raise Unavailable("; ".join(f"{k}: {v}" for k, v in problems.items())[:400])
    return sorted(on & set(CONTENT_TYPES))


def read_events(token: str, tenant: str, ct: str, start: datetime, end: datetime) -> list[dict]:
    q = urllib.parse.urlencode({"contentType": ct, "startTime": start.strftime("%Y-%m-%dT%H:%M:%S"),
                                "endTime": end.strftime("%Y-%m-%dT%H:%M:%S")})
    url, blobs = f"{MANAGE}/{tenant}/activity/feed/subscriptions/content?{q}", []
    for _ in range(20):
        doc, headers = _get(token, url)
        blobs += [b.get("contentUri") for b in (doc or []) if isinstance(b, dict) and b.get("contentUri")]
        url = headers.get("nextpageuri")
        if not url or len(blobs) >= MAX_BLOBS:
            break
    events: list[dict] = []
    for uri in blobs[:MAX_BLOBS]:
        doc, _ = _get(token, uri)
        events += [e for e in (doc or []) if isinstance(e, dict)]
    return events


def _params(e: dict) -> dict[str, str]:
    out = {}
    for p in (e.get("Parameters") or []) + (e.get("OperationProperties") or []):
        if isinstance(p, dict) and p.get("Name"):
            out[str(p["Name"])] = str(p.get("Value") or "")
    return out


def _domain(addr: str) -> str:
    a = addr.strip().strip("<>").lower()
    if a.startswith("smtp:"):
        a = a[5:]
    return a.rsplit("@", 1)[-1] if "@" in a else ""


def _targets(value: str) -> list[str]:
    import re
    return re.findall(r"[A-Za-z0-9._%+'-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value or "")[:10]


def _ip(v: Any) -> str | None:
    """'1.2.3.4', '1.2.3.4:443' or '[2001:db8::1]:443' -> the address, else None."""
    import ipaddress
    t = str(v or "").strip()
    if t.startswith("["):
        t = t[1:].split("]")[0]
    elif t.count(":") == 1:
        t = t.split(":")[0]
    try:
        return str(ipaddress.ip_address(t))
    except ValueError:
        return None


def _ext_id(*parts: Any) -> str:
    return "m365act-" + hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:40]


def _row(e: dict, rule_id: str, level: int, title: str, group: str, extra: dict | None = None) -> dict | None:
    ts = _ts(e.get("CreationTime"))
    if ts is None:
        return None
    user = clean(e.get("UserId"), 256).lower()
    return {
        "source": "m365", "external_id": _ext_id(e.get("Id") or "", rule_id), "ts": ts, "severity": _sev(level),
        "level": level, "rule_id": rule_id[:32], "rule_description": clean(title, 300),
        "rule_groups": ["m365", group, rule_id], "mitre_ids": ["T1114.003"] if "fwd" in rule_id else [],
        "mitre_tactics": ["Collection"] if "fwd" in rule_id else [], "agent_id": None, "agent_name": "Microsoft 365",
        "agent_ip": None, "src_ip": _ip(e.get("ClientIP") or e.get("ClientIPAddress")),
        "location": clean(e.get("ObjectId"), 300) or None,
        "raw": {"user": user, "operation": clean(e.get("Operation"), 64), "workload": clean(e.get("Workload"), 32),
                "object": clean(e.get("ObjectId"), 300), **(extra or {})},
    }


def normalise_exchange(e: dict, own: set[str]) -> dict | None:
    op = str(e.get("Operation") or "")
    p = _params(e)
    user = clean(e.get("UserId"), 256).lower()
    mailbox = clean(p.get("Identity") or e.get("ObjectId") or user, 200)
    if "/" in mailbox or "\\" in mailbox:
        mailbox = user or mailbox       # an Exchange object path (server/organisation/name\rule): name the account
    if op in ("New-InboxRule", "Set-InboxRule", "UpdateInboxRules"):
        fwd = [t for k in ("ForwardTo", "ForwardAsAttachmentTo", "RedirectTo") for t in _targets(p.get(k, ""))]
        actions = " ".join(p.values()).lower()
        if not fwd and op == "UpdateInboxRules":
            fwd = [t for t in _targets(actions) if "forward" in actions or "redirect" in actions]
        outside = [t for t in fwd if _domain(t) not in own]
        folder = (p.get("MoveToFolder") or "").strip().lower()
        hides = p.get("DeleteMessage", "").lower() == "true" or any(folder.endswith(f) for f in HIDE_FOLDERS) \
            or ("movetofolder" in actions and any(f in actions for f in HIDE_FOLDERS[:3]))
        rule = clean(p.get("Name") or p.get("RuleName"), 80)
        if outside:
            return _row(e, "m365-mail-fwd-ext", 12, f"Inbox rule forwards mail outside the organisation: {mailbox} "
                        f"to {', '.join(outside[:3])}", "mailbox", {"targets": outside, "rule": rule})
        if hides:
            return _row(e, "m365-mail-rule-hide", 10, f"Inbox rule hides mail (delete or move to "
                        f"{folder or 'a hidden folder'}): {mailbox}", "mailbox", {"rule": rule, "folder": folder})
        if fwd:
            return _row(e, "m365-mail-fwd-int", 5, f"Inbox rule forwards mail inside the organisation: {mailbox}",
                        "mailbox", {"targets": fwd, "rule": rule})
        return None
    if op == "Set-Mailbox":
        fwd = _targets(p.get("ForwardingSmtpAddress", "")) + _targets(p.get("ForwardingAddress", ""))
        if not fwd:
            return None
        outside = [t for t in fwd if _domain(t) not in own]
        if outside:
            return _row(e, "m365-mail-fwd-ext", 12, f"Mailbox forwarding to outside the organisation set on {mailbox}:"
                        f" {', '.join(outside[:3])}", "mailbox", {"targets": outside})
        return _row(e, "m365-mail-fwd-int", 5, f"Mailbox forwarding set on {mailbox}", "mailbox", {"targets": fwd})
    if op in ("New-TransportRule", "Set-TransportRule"):
        keys = ("RedirectMessageTo", "BlindCopyTo", "AddToRecipients", "CopyTo")
        dest = [t for k in keys for t in _targets(p.get(k, ""))]
        if not dest:
            return None
        outside = [t for t in dest if _domain(t) not in own]
        return _row(e, "m365-mail-transport", 12 if outside else 8, f"Transport rule copies or redirects mail to "
                    f"{', '.join((outside or dest)[:3])} (by {user})", "mailbox", {"targets": dest})
    if op == "Add-MailboxPermission" and "fullaccess" in p.get("AccessRights", "").lower():
        return _row(e, "m365-mail-fullaccess", 8, f"Full access to mailbox {mailbox} granted to "
                    f"{clean(p.get('User'), 120)} (by {user})", "mailbox")
    if op == "Add-RecipientPermission" and "sendas" in p.get("AccessRights", "").lower():
        return _row(e, "m365-mail-sendas", 8, f"Send As on {mailbox} granted to {clean(p.get('Trustee'), 120)} "
                    f"(by {user})", "mailbox")
    return None


def normalise_sharepoint(events: list[dict]) -> list[dict]:
    out, per_hour = [], defaultdict(list)
    for e in events:
        op = str(e.get("Operation") or "")
        user = clean(e.get("UserId"), 256).lower()
        ts = _ts(e.get("CreationTime"))
        if ts is None:
            continue
        if op == "FileMalwareDetected":
            r = _row(e, "m365-sp-malware", 12, f"Malware detected in a SharePoint/OneDrive file: "
                     f"{clean(e.get('SourceFileName') or e.get('ObjectId'), 120)}", "sharepoint")
            out.append(r)
        elif op == "AnonymousLinkCreated":
            day = ts.date().isoformat()
            r = _row(e, "m365-sp-anon", 7, f"'Anyone' sharing link created by {user}: "
                     f"{clean(e.get('SourceFileName') or e.get('ObjectId'), 120)}", "sharepoint")
            if r:
                r["external_id"] = _ext_id("anon", user, e.get("ObjectId"), day)
            out.append(r)
        elif op in ("SharingInvitationCreated", "AddedToSecureLink", "SharingSet") and \
                str(e.get("TargetUserOrGroupType") or "").lower() == "guest":
            day = ts.date().isoformat()
            r = _row(e, "m365-sp-guest", 5, f"Shared with a guest by {user}: "
                     f"{clean(e.get('SourceFileName') or e.get('ObjectId'), 120)} to "
                     f"{clean(e.get('TargetUserOrGroupName'), 120)}", "sharepoint")
            if r:
                r["external_id"] = _ext_id("guest", user, e.get("ObjectId"), e.get("TargetUserOrGroupName"), day)
            out.append(r)
        elif op in ("FileDownloaded", "FileSyncDownloadedFull", "FileDeleted", "FileRecycled"):
            kind = "del" if op in ("FileDeleted", "FileRecycled") else "dl"
            per_hour[(user, kind, ts.replace(minute=0, second=0, microsecond=0))].append(e)
    for (user, kind, hour), rows in per_hour.items():
        if len(rows) < MASS:
            continue
        word = "deleted" if kind == "del" else "downloaded"
        r = _row(rows[-1], f"m365-sp-mass{kind}", 10, f"{len(rows)} files {word} from SharePoint/OneDrive by {user} "
                 "within an hour", "sharepoint", {"files": len(rows)})
        if r:
            r["external_id"] = _ext_id("mass", kind, user, hour.isoformat())
        out.append(r)
    return [r for r in out if r]


def own_domains(graph_get) -> set[str]:
    """The tenant's own (verified) domains from Graph /domains (Directory.Read.All)."""
    try:
        doc = graph_get("/domains?$select=id,isVerified")
    except Exception:  # noqa: BLE001 (falls back to the sign-in accounts' domains)
        return set()
    return {str(d.get("id")).lower() for d in doc.get("value") or [] if isinstance(d, dict) and d.get("isVerified")}


def poll(token: str, tenant: str, cursors: dict, own: set[str], now: datetime | None = None) -> tuple[list[dict], dict]:
    """New alerts and the updated cursors. Raises NotPermitted when ActivityFeed.Read is missing."""
    now = now or datetime.now(UTC)
    problems: dict[str, str] = {}
    enabled = ensure_subscriptions(token, tenant, problems)
    rows: list[dict] = []
    counts = {}
    for ct in enabled:
        start = max(_ts(cursors.get(ct)) or now - WINDOW, now - WINDOW)
        # Read in one-hour slices: a long window can time out at Microsoft (504) when the tenant is busy. A slice
        # that fails stops this content type for now; the cursor keeps the slices already read.
        events: list[dict] = []
        t = start
        try:
            while t < now:
                end = min(t + CHUNK, now)
                events += read_events(token, tenant, ct, t, end)
                t = end
        except ServiceError as e:
            raise Unavailable(str(e)) from None
        except Unavailable as e:
            problems[ct] = str(e)
        events = list({str(e.get("Id") or id(e)): e for e in events}.values())
        counts[ct] = len(events)
        if ct == "Audit.Exchange":
            rows += [r for r in (normalise_exchange(e, own) for e in events) if r]
        else:
            rows += normalise_sharepoint(events)
        if t > start:
            cursors[ct] = t.isoformat()
    return rows, {"enabled": enabled, "events": counts, "problems": problems}
