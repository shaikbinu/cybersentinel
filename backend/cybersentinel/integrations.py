# ruff: noqa: E501  (catalogue text)
"""Integrations: the catalogue shown on the Integrations page and the switches the workers obey.

Each integration has an on/off switch (off stops collection, keeps the data already collected), non-secret
settings, credentials kept in OpenBao only (kv/connectors/<name>; the console never shows them back), and a
"Test connection" request that the worker owning the integration answers within seconds. Workers call
`enabled()`, `take_test()` and `report_test()`; the API changes the rows (audited).
"""

import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import ConnectorStatus, FeedStatus, Integration


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    secret: bool = False
    kind: str = "text"          # text | password | int
    required: bool = True
    help: str = ""
    min: int | None = None
    max: int | None = None


@dataclass(frozen=True)
class Kind:
    name: str
    label: str
    category: str
    about: str
    available: bool                      # implemented in this release
    fields: tuple[Field, ...] = ()
    status_sources: tuple[str, ...] = ()  # feed_status sources, else connector_status[name]
    worker: str = ""                      # container that answers tests
    planned: str = ""                     # when not available yet
    notes: tuple[str, ...] = field(default=())


CATALOGUE: tuple[Kind, ...] = (
    Kind("wazuh", "Wazuh", "Endpoint and SIEM", "Alerts and agents from the Wazuh indexer and manager API, read-only.",
         True, (
             Field("indexer_user", "Indexer user (read-only)"),
             Field("indexer_password", "Indexer password", secret=True, kind="password"),
             Field("api_user", "Manager API user (read-only)"),
             Field("api_password", "Manager API password", secret=True, kind="password"),
             Field("min_level", "Lowest alert level copied", kind="int", required=False, min=3, max=15,
                   help="Default 7. Noisy rules are better suppressed on the Alert noise page than cut here."),
         ), worker="cs-wazuh",
         notes=("The Wazuh address is fixed at deployment (the firewall lets only the connector reach it).",
                "Certificates are pinned: a test shows the certificates Wazuh presents, and an administrator trusts them.")),
    Kind("misp", "MISP", "Threat intelligence", "IDS-flagged indicators from the MISP on this server, hourly.", True,
         status_sources=("misp",), worker="cs-intel",
         notes=("MISP runs on this server; its API key is created at deployment.",)),
    Kind("indicator_feeds", "Known-bad address lists", "Threat intelligence",
         "abuse.ch Feodo Tracker and Spamhaus DROP through the egress proxy, hourly.", True,
         status_sources=("feodo", "spamhaus_drop"), worker="cs-intel"),
    Kind("public_feeds", "Vulnerability feeds", "Threat intelligence",
         "CISA Known Exploited Vulnerabilities and NVD critical CVEs through the egress proxy, hourly.", True,
         status_sources=("cisa_kev", "nvd"), worker="cs-intel"),
    Kind("clear_ndr", "Clear NDR", "Network", "Network detections from Clear NDR Community.", False, planned="module 8"),
    Kind("fortigate", "FortiGate", "Network", "Firewall, VPN and IPS events by syslog over TLS.", False,
         planned="module 8"),
    Kind("sentinelone", "SentinelOne", "Endpoint and SIEM", "EDR threats and agent status through the API.", False,
         planned="module 8"),
    Kind("m365", "Microsoft 365 / Entra ID", "Identity and cloud", "Sign-ins, audit and security alerts.", False,
         planned="module 8"),
    Kind("syslog", "Other network devices", "Network", "Switches, routers and appliances by syslog.", False,
         planned="module 8"),
    Kind("active_directory", "Active Directory", "Identity and cloud",
         "Read-only security assessment of the domain.", False, planned="module 7"),
)
BY_NAME = {k.name: k for k in CATALOGUE}


def row(db: Session, name: str) -> Integration:
    r = db.get(Integration, name)
    if r is None:
        r = Integration(name=name, enabled=True, settings={}, secret_fields=[], updated_at=datetime.now(UTC),
                        updated_by="system")
        db.add(r)
        db.flush()
    return r


def enabled(db: Session, name: str) -> bool:
    r = db.get(Integration, name)
    return True if r is None else r.enabled   # integrations deployed before this page stay on


def settings(db: Session, name: str) -> dict:
    r = db.get(Integration, name)
    return dict(r.settings or {}) if r else {}


def take_test(db: Session, name: str) -> Integration | None:
    """The pending test request for this integration, if any (the worker then runs the test)."""
    r = db.get(Integration, name)
    if r is None or r.test_requested_at is None:
        return None
    done = (r.test_result or {}).get("requested_at")
    return None if done == r.test_requested_at.isoformat() else r


def report_test(db: Session, r: Integration, ok: bool, message: str, **extra) -> None:
    r.test_result = {"ok": ok, "message": message[:500], "at": datetime.now(UTC).isoformat(),
                     "requested_at": r.test_requested_at.isoformat() if r.test_requested_at else None, **extra}
    db.commit()


def wait(seconds: float, names: tuple[str, ...], step: float = 5.0) -> None:
    """Sleep, but wake early when a test is requested for one of these integrations or a switch changes."""
    from .db import _sessionmaker
    end = time.monotonic() + seconds
    with _sessionmaker()() as db:
        before = {n: enabled(db, n) for n in names}
    while time.monotonic() < end:
        time.sleep(min(step, max(0.0, end - time.monotonic())))
        with _sessionmaker()() as db:
            for n in names:
                if enabled(db, n) != before[n] or take_test(db, n) is not None:
                    return


def status(db: Session, kind: Kind) -> dict:
    if kind.status_sources:
        rows = db.execute(select(FeedStatus).where(FeedStatus.source.in_(kind.status_sources))).scalars().all()
        ok = [r.last_success for r in rows if r.last_success]
        errors = [f"{r.source}: {r.last_error}" for r in rows if r.last_error]
        return {"last_success": max(ok) if ok else None, "last_attempt": max((r.last_attempt for r in rows
                                                                             if r.last_attempt), default=None),
                "last_error": "; ".join(errors)[:500] or None}
    c = db.get(ConnectorStatus, kind.name)
    if c is None:
        return {"last_success": None, "last_attempt": None, "last_error": None}
    return {"last_success": c.last_success, "last_attempt": c.last_attempt, "last_error": c.last_error,
            "detail": c.detail or {}}
