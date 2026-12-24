"""Notifications to Microsoft Teams channels (the "Microsoft Teams channel" integration), sent by the cs-intel worker.

Each channel is a Teams Workflows webhook ("Send webhook alerts to a channel"). Its URL works like a password: it is
kept in OpenBao and never shown again. Messages go through the egress proxy to the webhook's host only, once that host
is approved under Internet access. A channel posts:
  - open incidents at or above its lowest severity (once per incident, also when an incident is raised to it later),
  - escalations (escalation.py): incidents nobody picked up in time.
Only incidents that appear after the channel was added are posted, never the backlog. A message holds the severity,
incident number, status and a link to the console; with content "title" also the incident title, asset and rule code.
Never alert logs, evidence or anything that lets someone act from Teams: the link opens the console, where sign-in and
MFA apply. Failed messages are retried a few times, then left as errors on the channel's card.
"""

import json
import re
import urllib.parse
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from . import escalation, incidents
from . import integrations as ig
from .config import get_settings
from .escalation import picked_up
from .feeds import _status, clean
from .models import Incident, Integration, Notification

TEMPLATE = "teams"
HOST_SUFFIXES = (".logic.azure.com", ".api.powerplatform.com", ".webhook.office.com")
MAX_ATTEMPTS = 5
PER_ROUND = 10                 # messages per channel per minute, at most
WINDOW = timedelta(hours=24)   # only incidents active in the last day are posted
_MARKUP = re.compile(r"[\[\]()*_`~<>#|\\{}]")


def webhook_host(url: str) -> str:
    """The host of a Teams webhook URL; ValueError with the reason when it is not one."""
    u = urllib.parse.urlsplit((url or "").strip())
    host = (u.hostname or "").lower()
    try:
        port = u.port
    except ValueError:
        port = -1
    if u.scheme != "https" or u.username or u.password or port not in (None, 443) or not ig.HOST_RE.match(host):
        raise ValueError("The webhook URL must start with https:// and name a public host")
    if not host.endswith(HOST_SUFFIXES):
        raise ValueError("Enter the URL of a Teams Workflows webhook (a logic.azure.com or api.powerplatform.com "
                         "address, or an older webhook.office.com one)")
    return host


def channels(db: Session) -> list[Integration]:
    return [r for r in ig.added(db, TEMPLATE) if r.enabled]


def _channel_status(db: Session, name: str, **result) -> None:
    """A channel's status belongs to the customer the channel belongs to, also when this round works for the
    whole platform."""
    r = Integration.find(db, name)
    _status(db, name, customer=r.customer_id if r is not None else None, **result)


def _plain(value, limit: int) -> str:
    """Text for a card: no control characters, no markdown or link syntax (titles can carry attacker text)."""
    return re.sub(r"\s+", " ", _MARKUP.sub(" ", clean(value, limit))).strip()


def _queue(db: Session, channel: str, event: str, incident_id: int) -> bool:
    stmt = insert(Notification).values(channel=channel, event=event, incident_id=incident_id, status="pending",
                                       attempts=0, created_at=datetime.now(UTC))
    stmt = stmt.on_conflict_do_nothing(index_elements=["channel", "event", "incident_id"]).returning(Notification.id)
    return db.execute(stmt).first() is not None      # a row comes back only when the message was new


def collect(db: Session, now: datetime | None = None) -> int:
    """Queue the messages each switched-on channel should post. Returns how many were queued."""
    now = now or datetime.now(UTC)
    queued = 0
    for r in channels(db):
        ready, why = ig.egress_ready(db, r.name)
        if not ready:                      # nothing is queued before the webhook's host is approved
            _channel_status(db, r.name, success=False, error=why)
            continue
        st = ig.settings(db, r.name)
        added = r.created_at or now
        if st.get("new_incidents", 1):
            floor = incidents.SEVERITY_RANK.get(str(st.get("min_severity") or "high"), 3)
            sevs = [s for s, n in incidents.SEVERITY_RANK.items() if n >= floor]
            for iid in db.execute(select(Incident.id).where(
                    Incident.status.in_(incidents.OPEN), Incident.handled_auto.is_(False),
                    Incident.severity.in_(sevs), Incident.created_at >= added,
                    Incident.last_seen >= now - WINDOW).order_by(Incident.created_at).limit(100)).scalars():
                queued += _queue(db, r.name, "incident", iid)
        if st.get("escalations", 1):
            for iid, level in db.execute(select(Incident.id, Incident.escalation_level).where(
                    Incident.status.in_(incidents.OPEN), Incident.escalation_level > 0,
                    Incident.escalated_at >= max(added, now - WINDOW)).limit(100)).all():
                queued += _queue(db, r.name, f"escalation-{level}", iid)
    db.commit()
    return queued


def card(inc: Incident, event: str, content: str = "title") -> dict:
    """The Adaptive Card message for one incident event."""
    sev = inc.severity.upper()
    if event == "incident":
        head = f"{sev} incident #{inc.id}"
    elif event == "escalation-1":
        head = f"Escalation: {sev} incident #{inc.id} has not been picked up"
    else:
        head = f"Escalation: {sev} incident #{inc.id} is still not picked up"
    body: list[dict] = [{"type": "TextBlock", "text": head, "weight": "Bolder", "size": "Medium", "wrap": True,
                         "color": "Attention" if inc.severity in ("critical", "high") else "Warning"}]
    facts = [{"title": "Severity", "value": inc.severity}, {"title": "Status", "value": inc.status},
             {"title": "Owner", "value": _plain(inc.assignee, 64) or "Unassigned"},
             {"title": "Opened", "value": inc.created_at.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
              if inc.created_at else ""}]
    if content == "title":
        body.append({"type": "TextBlock", "text": _plain(inc.title, 200), "wrap": True})
        asset = _plain(inc.agent_name or inc.src_ip or "", 128)
        facts[1:1] = [f for f in ({"title": "Rule", "value": _plain(inc.code or inc.rule, 32)},
                                  {"title": "Asset", "value": asset}) if f["value"]]
        facts.append({"title": "Alerts", "value": str(inc.alert_count)})
    body.append({"type": "FactSet", "facts": facts})
    actions = []
    base = (get_settings().console_url or "").rstrip("/")
    if base.startswith("https://"):
        actions.append({"type": "Action.OpenUrl", "title": "Open in Cyber Sentinel",
                        "url": f"{base}/incidents?id={inc.id}"})
    content_card = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": body, "actions": actions}
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                "contentUrl": None, "content": content_card}]}


def post(url: str, payload: dict) -> None:
    """POST one message to a webhook through the egress proxy. Errors never include the URL."""
    from .providers import ServiceError, http
    webhook_host(url)
    status, _ = http("POST", url, {"Content-Type": "application/json"}, json.dumps(payload).encode(),
                     max_bytes=64 * 1024)
    if status in (401, 403, 404):
        raise ServiceError(f"Teams refused the webhook ({status}): it may have been removed; paste a new URL")
    if status == 429:
        raise ServiceError("Teams is throttling this webhook (429); the message is retried")
    if status not in (200, 201, 202):
        raise ServiceError(f"Teams answered {status}")


def _backoff(attempts: int) -> timedelta:
    return timedelta(minutes=min(60, 2 ** attempts))


def send(db: Session, now: datetime | None = None) -> int:
    """Send waiting messages, at most PER_ROUND per channel. Returns how many were sent."""
    from . import sources
    from .providers import ServiceError
    now = now or datetime.now(UTC)
    rows = db.execute(select(Notification).where(Notification.status == "pending")
                      .order_by(Notification.created_at, Notification.id).limit(200)).scalars().all()
    per: dict[str, int] = {}
    failed: dict[str, str] = {}
    sent = 0
    for n in rows:
        if n.last_attempt is not None and now - n.last_attempt < _backoff(n.attempts):
            continue
        if per.get(n.channel, 0) >= PER_ROUND or n.channel in failed:
            continue
        r = Integration.find(db, n.channel)
        inc = db.get(Incident, n.incident_id)
        why = None
        if r is None or not r.enabled:
            why = "the channel is switched off or was removed"
        elif inc is None:
            why = "the incident no longer exists"
        elif inc.status not in incidents.OPEN:
            why = "the incident was closed before the message was sent"
        elif n.event.startswith("escalation") and (inc.escalation_level == 0 or picked_up(inc)):
            why = "the incident was picked up before the message was sent"
        if why:
            n.status, n.error = "skipped", why
            db.commit()
            continue
        ok, reason = ig.egress_ready(db, n.channel)
        if not ok:
            failed[n.channel] = reason
            continue
        per[n.channel] = per.get(n.channel, 0) + 1
        n.attempts, n.last_attempt = n.attempts + 1, now
        try:
            url = str(sources.creds(db, n.channel).get("webhook_url") or "")
            if not url:
                raise ServiceError("no webhook URL is stored for this channel")
            post(url, card(inc, n.event, str(ig.settings(db, n.channel).get("content") or "title")))
            n.status, n.sent_at, n.error = "sent", now, None
            sent += 1
        except (ServiceError, ValueError) as exc:
            n.error = clean(str(exc), 500)
            if n.attempts >= MAX_ATTEMPTS:
                n.status = "error"
            failed[n.channel] = n.error
        db.commit()
    for name in set(per) | set(failed):
        if name in failed:
            _channel_status(db, name, success=False, error=failed[name])
        else:
            total = db.execute(select(Notification.id).where(Notification.channel == name,
                                                             Notification.status == "sent")).all()
            _channel_status(db, name, success=True, count=len(total))
    db.commit()
    return sent


def run(db: Session) -> dict[str, int]:
    """One round: escalation timers, then queue and send messages."""
    escalated = len(escalation.run(db))
    if not channels(db):
        return {"escalated": escalated, "queued": 0, "sent": 0}
    return {"escalated": escalated, "queued": collect(db), "sent": send(db)}


def _when(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")
    except (TypeError, ValueError):
        return "?"


def platform_card(new: list[dict], recovered: list[dict], minimal: bool = False) -> dict:
    """One message about the platform itself (platform_health.py): new problems and recoveries. minimal leaves out
    the details (host names, error text), like the channel's "minimal" content setting does for incidents."""
    body: list[dict] = [{"type": "TextBlock", "text": "Cyber Sentinel platform", "weight": "Bolder", "size": "Medium",
                         "wrap": True}]
    for p in new:
        body.append({"type": "TextBlock", "wrap": True, "weight": "Bolder",
                     "color": "Attention" if p.get("severity") in ("critical", "high") else "Warning",
                     "text": f"Problem: {_plain(p.get('title'), 200)}"})
        if p.get("detail") and not minimal:
            body.append({"type": "TextBlock", "wrap": True, "isSubtle": True, "text": _plain(p["detail"], 400)})
    for r in recovered:
        body.append({"type": "TextBlock", "wrap": True, "weight": "Bolder", "color": "Good",
                     "text": f"Resolved: {_plain(r.get('title'), 200)}"})
        body.append({"type": "TextBlock", "wrap": True, "isSubtle": True,
                     "text": f"From {_when(r.get('first_seen'))} to {_when(r.get('ended'))}"})
    actions = []
    base = (get_settings().console_url or "").rstrip("/")
    if base.startswith("https://"):
        actions.append({"type": "Action.OpenUrl", "title": "Open Platform health", "url": f"{base}/admin/health"})
    content = {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
               "version": "1.4", "body": body, "actions": actions}
    return {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive",
                                                "contentUrl": None, "content": content}]}


def post_platform(db: Session, new: list[dict], recovered: list[dict]) -> bool:
    """Post platform problems and recoveries to every channel with "Post platform problems" on. True when the
    message reached at least one channel, or when no channel wants it (nothing to wait for)."""
    from . import sources
    from .providers import ServiceError
    wanted = [r for r in channels(db) if ig.settings(db, r.name).get("platform", 1)]
    if not wanted:
        return True
    delivered = False
    for r in wanted:
        if not ig.egress_ready(db, r.name)[0]:
            continue
        minimal = ig.settings(db, r.name).get("content") == "minimal"
        try:
            url = str(sources.creds(db, r.name).get("webhook_url") or "")
            if url:
                post(url, platform_card(new, recovered, minimal))
                delivered = True
        except (ServiceError, ValueError) as exc:
            _channel_status(db, r.name, success=False, error=clean(str(exc), 500))
    return delivered


def test(creds: dict, settings: dict) -> str:
    """Connection test: post a short test message to the channel."""
    from .providers import ServiceError
    url = str(creds.get("webhook_url") or "")
    if not url:
        raise ServiceError("no webhook URL is stored for this channel")
    post(url, {"type": "message", "attachments": [{
        "contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": None,
        "content": {"$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "type": "AdaptiveCard",
                    "version": "1.4", "body": [
                        {"type": "TextBlock", "text": "Cyber Sentinel test message", "weight": "Bolder", "wrap": True},
                        {"type": "TextBlock", "wrap": True, "text": "Notifications to this channel work. New incidents "
                         f"at {settings.get('min_severity') or 'high'} or above and escalations appear here."}]}}]})
    return "test message posted to the Teams channel"


TEST = {TEMPLATE: test}
