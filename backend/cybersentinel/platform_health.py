"""Platform self-monitoring: can Cyber Sentinel itself still see?

A SOC that has gone blind looks exactly like a quiet day, so these conditions are reported as problems:
  - OpenBao sealed or unreachable: no connector can read its credentials (after every OpenBao restart, for example
    a VM reboot, until three key custodians unseal it),
  - a data source (Wazuh, FortiGate, SentinelOne, Clear NDR, Microsoft 365, Active Directory) that has delivered
    nothing for longer than its limit, unless it was switched off on the Integrations page,
  - Wazuh running but storing no alerts at any level for over two hours (its indexer refused them, for example when
    the shard limit or the disk was full: on 9 December 2026 this went unnoticed for four and a half days),
  - Clear NDR answering but holding no alert of any severity for 24 hours (its log shipper stopped storing events:
    from 27 November 2026 this went unnoticed for almost four weeks, because every request still succeeded),
  - agents that stopped reporting (last seen 24 hours to 30 days ago; older ones are treated as retired).

The API computes the problems live for the console (Overview banner, Platform health page), so they show even when a
worker is down. The cs-intel worker runs run() every minute and posts new problems and recoveries to Microsoft Teams
channels that have "Post platform problems" on. While OpenBao is sealed the Teams webhook URL (kept in OpenBao) cannot
be read either: that message goes out as soon as it can, with how long the problem lasted.

The worker does this for one customer at a time: that customer's sources and agents (and OpenBao, which every
customer depends on), posted to that customer's own channels, with what was already announced remembered per customer.
"""

import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import vault
from .db import scope_of
from .models import ConnectorStatus, Customer, Endpoint, Integration, Setting

log = logging.getLogger("cybersentinel.platform_health")

KEY = "platform_health"
CONNECTORS = {"wazuh": "Wazuh", "fortigate": "FortiGate", "sentinelone": "SentinelOne", "clear_ndr": "Clear NDR",
              "m365": "Microsoft 365", "active_directory": "Active Directory", "paloalto": "Palo Alto",
              "veeam": "Veeam"}
DEFAULT_STALE = timedelta(minutes=30)       # every source polls each 1 to 2 minutes; AD uses its own schedule
AGENT_SILENT = timedelta(hours=24)
AGENT_RETIRED = timedelta(days=30)
AGENT_SOURCES = {"wazuh": "Wazuh", "sentinelone": "SentinelOne"}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2}
WAZUH_QUIET = timedelta(hours=2)            # Wazuh writes alerts every few seconds; two silent hours mean none are kept
NDR_COUNT_FRESH = timedelta(hours=3)        # the connector counts Clear NDR's own alerts of the day once an hour


def vault_state() -> dict:
    """OpenBao's seal status (sys/seal-status needs no token). Never raises."""
    try:
        r = vault._call("GET", "sys/seal-status")
    except (vault.VaultError, OSError, ValueError) as e:   # OSError: CA file missing; ValueError: bad answer
        return {"reachable": False, "sealed": None, "progress": 0, "threshold": 0, "detail": str(e)[:300]}
    return {"reachable": True, "sealed": bool(r.get("sealed")), "progress": int(r.get("progress") or 0),
            "threshold": int(r.get("t") or 0), "detail": None}


def _age(delta: timedelta) -> str:
    minutes = int(delta.total_seconds() // 60)
    if minutes < 120:
        return f"{minutes} min"
    if minutes < 48 * 60:
        return f"{minutes // 60} h"
    return f"{minutes // (24 * 60)} days"


def _customer_names(db: Session) -> dict[int, str]:
    return {i: n for i, n in db.execute(select(Customer.id, Customer.name).where(Customer.active.is_(True))).all()}


def clean_error(v) -> str:
    return (str(v)[:300] + ". Alerts that need attention can sit unseen until this is fixed: check the log of the "
            "source's container for the full error.")


def _problem(key: str, severity: str, title: str, detail: str, since: datetime | None) -> dict:
    return {"key": key, "severity": severity, "title": title, "detail": detail,
            "since": since.isoformat() if since else None}


def _wazuh_quiet(row: ConnectorStatus, now: datetime) -> dict | None:
    """The connector runs, but the newest alert in the Wazuh indexer is old: Wazuh is not storing alerts."""
    detail = row.detail if isinstance(row.detail, dict) else {}
    if "newest_alert" not in detail:
        return None                     # not measured this pass (older connector, or the check itself failed)
    try:
        newest = datetime.fromisoformat(detail["newest_alert"]) if detail["newest_alert"] else None
    except (TypeError, ValueError):
        return None
    if newest is not None and now - newest <= WAZUH_QUIET:
        return None
    title = (f"Wazuh has stored no new alerts for {_age(now - newest)}" if newest
             else "Wazuh has stored no alerts since yesterday")
    return _problem("quiet:wazuh", "high", title,
                    "The connector runs, but the Wazuh indexer holds no recent alerts at any level, so Wazuh and "
                    "Cyber Sentinel see nothing new. On the Wazuh server, check the Filebeat log for a shard limit "
                    "or disk watermark error, and the indexer disk space.", newest)


def _ndr_quiet(row: ConnectorStatus, now: datetime) -> dict | None:
    """The connector reaches Clear NDR, but Clear NDR itself holds no alert of any severity for the last 24 hours.
    The connector counts that once an hour (day_total, day_total_at in milliseconds)."""
    detail = row.detail if isinstance(row.detail, dict) else {}
    try:
        total = detail.get("day_total")
        at = datetime.fromtimestamp(int(detail["day_total_at"]) / 1000, UTC) if detail.get("day_total_at") else None
    except (TypeError, ValueError, OverflowError, OSError):
        return None
    if at is None or now - at > NDR_COUNT_FRESH or isinstance(total, bool) or not isinstance(total, int) or total > 0:
        return None                     # not measured lately (no guess), or Clear NDR does hold alerts
    return _problem("quiet:clear_ndr", "high", "Clear NDR has stored no alerts in the last 24 hours",
                    "The connector reaches Clear NDR, but Clear NDR itself holds no alert of any severity for the "
                    "last 24 hours, so its own dashboards are empty too. The sensor may still be capturing. On the "
                    "Clear NDR server, check that today's logstash indices exist and grow, and the fluentd "
                    "container log for errors pushing to OpenSearch.", at - timedelta(hours=24))


def problems(db: Session, now: datetime | None = None, vault_now: dict | None = None) -> list[dict]:
    """The platform's current problems, most serious first."""
    now = now or datetime.now(UTC)
    v = vault_now if vault_now is not None else vault_state()
    out: list[dict] = []
    sealed = v["reachable"] and v["sealed"]
    if not v["reachable"]:
        out.append(_problem("vault", "critical", "OpenBao is not reachable: connectors cannot read their credentials",
                            v["detail"] or "", None))
    elif sealed:
        out.append(_problem("vault", "critical", "OpenBao is sealed: connectors cannot read their credentials",
                            f"Unseal progress {v['progress']} of {v['threshold']}. Three key custodians unseal it on "
                            "the Platform health page or with deploy step 18, unseal.", None))
    stale_sources = set()
    # A platform session sees every customer's sources: with more than one customer each problem says whose it is.
    names = _customer_names(db) if scope_of(db) is None else {}
    # Columns, not objects: two customers' rows of the same name would be handed out as one object.
    cs = ConnectorStatus
    for row in db.execute(select(cs.name, cs.customer_id, cs.last_success, cs.last_error, cs.detail)
                          .where(cs.name.in_(list(CONNECTORS))).order_by(cs.customer_id, cs.name)).all():
        integ = db.execute(select(Integration).where(
            Integration.name == row.name, Integration.customer_id == row.customer_id)
            .execution_options(populate_existing=True)).scalar_one_or_none()
        if integ is not None and not integ.enabled:
            continue
        who = f"{names[row.customer_id]}: " if len(names) > 1 and row.customer_id in names else ""
        tag = f"@{row.customer_id}" if who else ""
        limit = DEFAULT_STALE
        if row.name == "active_directory":   # assessed every interval_hours (default 24), plus a margin for the run
            try:
                hours = int((integ.settings if integ is not None else {}).get("interval_hours") or 24)
            except (TypeError, ValueError):
                hours = 24
            limit = timedelta(hours=hours + 2)
        last = row.last_success
        d = row.detail if isinstance(row.detail, dict) else {}
        if last is not None and now - last <= limit and d.get("correlation_error"):
            # The feed works and stores alerts, but the pass that turns them into incidents and verdicts failed.
            out.append(_problem(f"correlation:{row.name}{tag}", "high",
                                who + f"New {CONNECTORS[row.name]} alerts are stored but incidents are not being "
                                "built or judged", clean_error(d["correlation_error"]), last))
        if last is not None and now - last <= limit:
            quiet = (_wazuh_quiet(row, now) if row.name == "wazuh"
                     else _ndr_quiet(row, now) if row.name == "clear_ndr" else None)
            if quiet:
                out.append(dict(quiet, key=quiet["key"] + tag, title=who + quiet["title"]))
            continue
        stale_sources.add(row.name)
        label = CONNECTORS[row.name]
        title = f"No data from {label} for {_age(now - last)}" if last else f"{label} has not delivered any data yet"
        why = (row.last_error or "no error reported")[:300]
        if sealed or not v["reachable"]:
            why += ". Most likely because OpenBao is " + ("sealed" if sealed else "not reachable")
        out.append(_problem(f"source:{row.name}{tag}", "high", who + title, why, last))
    silent = db.execute(select(Endpoint.source, Endpoint.name, Endpoint.last_seen).where(
        Endpoint.source.in_([s for s in AGENT_SOURCES if s not in stale_sources]),
        Endpoint.last_seen < now - AGENT_SILENT, Endpoint.last_seen >= now - AGENT_RETIRED)
        .order_by(Endpoint.last_seen)).all()
    if silent:
        # No brackets in these texts: the Teams card strips markup characters
        names = "; ".join(f"{n}: {AGENT_SOURCES[s]}, {_age(now - t)}" for s, n, t in silent[:10])
        more = f"; and {len(silent) - 10} more" if len(silent) > 10 else ""
        title = "1 agent stopped reporting" if len(silent) == 1 else f"{len(silent)} agents stopped reporting"
        out.append(_problem("agents", "medium", title, f"Not seen for over 24 hours: {names}{more}.", silent[0][2]))
    return sorted(out, key=lambda p: SEVERITY_ORDER[p["severity"]])


# --- messages to Teams (cs-intel worker) ------------------------------------------------------------------------

def _state(db: Session) -> dict:
    return Setting.read(db, KEY)[0]


def _save(db: Session, value: dict) -> None:
    Setting.write(db, KEY, value)


def run(db: Session, now: datetime | None = None, send=None) -> dict:
    """Compare the current problems with the last round and post what is new or recovered. Returns counts.

    A message that cannot be sent yet (OpenBao sealed, webhook host not approved) is kept and tried again next round.
    """
    from . import notify
    now = now or datetime.now(UTC)
    send = send or notify.post_platform
    current = {p["key"]: p for p in problems(db, now)}
    st = _state(db)
    known: dict = st.get("open") or {}            # key -> {"title", "first_seen", "announced"}
    outbox: list = st.get("outbox") or []          # recoveries waiting to be sent
    for key, p in current.items():
        if key not in known:
            known[key] = {"title": p["title"], "severity": p["severity"], "first_seen": now.isoformat(),
                          "announced": False}
        known[key]["title"], known[key]["detail"] = p["title"], p["detail"]
    for key in [k for k in known if k not in current]:
        k = known.pop(key)
        outbox.append({"title": k["title"], "first_seen": k["first_seen"], "ended": now.isoformat()})
    new = [dict(v, key=k) for k, v in known.items() if not v["announced"]]
    sent_new = sent_rec = 0
    if new or outbox:
        delivered = send(db, new, outbox)
        if delivered:
            for k in new:
                known[k["key"]]["announced"] = True
            sent_new, sent_rec, outbox = len(new), len(outbox), []
    _save(db, {"open": known, "outbox": outbox[-20:], "checked_at": now.isoformat()})
    db.commit()
    return {"problems": len(current), "announced": sent_new, "recovered": sent_rec}
