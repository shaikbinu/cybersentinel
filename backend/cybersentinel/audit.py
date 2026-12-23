"""Append-only, hash-chained audit log (design section 17).

Each row stores sha256(prev_hash || canonical JSON of its fields). Writers take a transaction-level
advisory lock so the chain stays linear; the table's triggers refuse UPDATE, DELETE and TRUNCATE.

There is one chain for the whole platform. A row belongs to the customer the session works for, or to no customer
when the session works for the platform; the database shows a customer only its own rows. Linking and verifying
therefore step outside the customer scope for the moment they read the chain.
"""

import hashlib
import ipaddress
import json
import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .db import platform_scope
from .models import AuditLog

GENESIS = b"\x00" * 32
_LOCK_KEY = 0x43530001  # "CS" + 1


def _canonical(row: dict[str, Any]) -> bytes:
    return json.dumps(row, sort_keys=True, separators=(",", ":"), default=str).encode()


def _fields(entry: AuditLog) -> dict[str, Any]:
    return {
        "ts": entry.ts.astimezone(UTC).isoformat(timespec="microseconds"),
        "actor_id": str(entry.actor_id) if entry.actor_id else None,
        "actor": entry.actor,
        "action": entry.action,
        "object_type": entry.object_type,
        "object_id": entry.object_id,
        "outcome": entry.outcome,
        "ip": str(entry.ip) if entry.ip else None,
        "trace_id": entry.trace_id,
        "details": entry.details or {},
    }


def _norm_ip(ip: str | None) -> str | None:
    if not ip:
        return None
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


def compute_hash(prev_hash: bytes, entry: AuditLog) -> bytes:
    return hashlib.sha256(prev_hash + _canonical(_fields(entry))).digest()


def record(
    db: Session,
    action: str,
    *,
    outcome: str = "success",
    actor_id: uuid.UUID | None = None,
    actor: str | None = None,
    object_type: str | None = None,
    object_id: str | None = None,
    ip: str | None = None,
    trace_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Add an audit row to the caller's transaction; it commits (or rolls back) with the change it describes."""
    db.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": _LOCK_KEY})
    with platform_scope(db):   # the previous row may belong to another customer
        prev = db.execute(select(AuditLog.hash).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
    entry = AuditLog(
        ts=datetime.now(UTC),
        actor_id=actor_id,
        actor=actor,
        action=action,
        object_type=object_type,
        object_id=object_id,
        outcome=outcome,
        ip=_norm_ip(ip),
        trace_id=trace_id,
        details=details or {},
    )
    entry.prev_hash = prev or GENESIS
    entry.hash = compute_hash(entry.prev_hash, entry)
    db.add(entry)
    db.flush()
    return entry


def verify_chain(db: Session, batch: int = 5000) -> dict[str, Any]:
    """Walk the whole log, every customer's rows included; report the first row whose link or hash does not
    match. Only the result leaves this function."""
    with platform_scope(db):
        return _walk(db, batch)


def _walk(db: Session, batch: int) -> dict[str, Any]:
    prev = GENESIS
    checked = 0
    last_id = 0
    while True:
        rows = db.execute(
            select(AuditLog).where(AuditLog.id > last_id).order_by(AuditLog.id).limit(batch)
        ).scalars().all()
        if not rows:
            return {"ok": True, "checked": checked, "first_bad_id": None}
        for row in rows:
            if row.prev_hash != prev or compute_hash(prev, row) != row.hash:
                return {"ok": False, "checked": checked, "first_bad_id": row.id}
            prev = row.hash
            checked += 1
            last_id = row.id
