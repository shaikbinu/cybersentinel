"""Shared plumbing for connectors that poll a device on the customer's LAN over HTTPS (module 8: FortiGate,
Clear NDR, Palo Alto, and Veeam). Read-only by design: these connectors only send GET requests (Veeam: plus its
sign-in and sign-out).

- Address: set on the Integrations page as "IP" or "IP:port" (private IPv4 only, never this server's container
  networks). Changing it needs an administrator and a fresh MFA code, because the server firewall follows it: the
  root helper cs-firewall-sync copies the validated list into the nftables set of that connector (the connector's
  container may open TCP to those address and port pairs only) and reports what it applied.
- Certificates: devices usually have self-signed certificates. A connection test shows the SHA-256 fingerprint the
  device presents; an administrator compares it and trusts it. Nothing (no token) is sent before the certificate
  matches the trusted one.
- Credentials (API tokens) live in OpenBao, kv/connectors/<name>, readable only by that connector's AppRole.
"""

import hashlib
import ipaddress
import logging
import os
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from ..models import Alert, ConnectorStatus
from .wazuh import PinError, PinnedClient, presented_fingerprint

log = logging.getLogger("cybersentinel.connectors.lan")
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
_OWN = ipaddress.ip_network("172.31.0.0/16")


@dataclass(frozen=True)
class Target:
    name: str          # integration name
    label: str
    set_name: str      # nftables set (ipv4_addr . inet_service) the connector may reach
    default_port: int
    max: int
    conn_ip: str       # fixed address of the connector container


TARGETS = {
    "fortigate": Target("fortigate", "FortiGate", "fgt_targets", 443, 2, "172.31.10.22"),
    "clear_ndr": Target("clear_ndr", "Clear NDR", "ndr_targets", 443, 1, "172.31.10.23"),
    "paloalto": Target("paloalto", "Palo Alto", "pan_targets", 443, 2, "172.31.10.24"),
    "veeam": Target("veeam", "Veeam", "veeam_targets", 9419, 1, "172.31.10.25"),
}


def ip_allowed(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and any(a in n for n in _PRIVATE) and a not in _OWN


def parse_targets(value: str, default_port: int) -> list[tuple[str, int]]:
    """"IP" or "IP:port", comma- or space-separated. Raises ValueError on anything else."""
    out: list[tuple[str, int]] = []
    for part in str(value or "").replace(";", ",").replace(" ", ",").split(","):
        part = part.strip()
        if not part:
            continue
        host, _, port = part.partition(":")
        ip = str(ipaddress.IPv4Address(host))
        p = int(port) if port else default_port
        if not 1 <= p <= 65535:
            raise ValueError(f"port {p}")
        out.append((ip, p))
    return list(dict.fromkeys(out))


def fmt(targets: list[tuple[str, int]]) -> str:
    return ", ".join(f"{ip}:{p}" for ip, p in targets)


def configured(db: Session, name: str) -> list[tuple[str, int]]:
    from .. import integrations
    t = TARGETS[name]
    try:
        return parse_targets(integrations.settings(db, name).get("address") or "", t.default_port)
    except ValueError:
        return []


def wanted(db: Session, name: str) -> list[tuple[str, int]]:
    """Addresses set on the Integrations page, validated: what the host helper should allow."""
    return [x for x in configured(db, name) if ip_allowed(x[0])][:TARGETS[name].max]


def applied(db: Session | None, name: str) -> list[tuple[str, int]]:
    """What the firewall currently allows for this connector, as reported by cs-firewall-sync."""
    from .. import integrations
    from ..db import _sessionmaker
    own = db is None
    db = db or _sessionmaker()()
    try:
        r = db.get(integrations.Integration, name)
        raw = ((r.settings or {}) if r else {}).get("firewall_targets") or []
        return [(str(ip), int(p)) for ip, p in raw]
    finally:
        if own:
            db.close()


def record_applied(db: Session, name: str, pairs: list[tuple[str, int]]) -> bool:
    from .. import audit, integrations
    t = TARGETS[name]
    pairs = [(ip, p) for ip, p in pairs if ip_allowed(ip) and 1 <= p <= 65535][:t.max]
    r = integrations.row(db, name)
    st = dict(r.settings or {})
    if [tuple(x) for x in st.get("firewall_targets") or []] == pairs:
        return False
    st["firewall_targets"], st["firewall_at"] = [list(x) for x in pairs], datetime.now(UTC).isoformat()
    r.settings = st
    audit.record(db, f"firewall.{name}_applied", actor="cs-firewall-sync", object_type="integration", object_id=name,
                 details={"targets": fmt(pairs), "protocol": "tcp"})
    db.commit()
    return True


def pin_key(ip: str, port: int) -> str:
    return f"cert_{ip.replace('.', '_')}_{port}"


def client(ip: str, port: int, creds: dict, timeout: float = 30) -> PinnedClient:
    pin = (creds.get(pin_key(ip, port)) or "").replace(":", "").lower()
    if not pin:
        raise PinError(f"the certificate of {ip}:{port} is not trusted yet: run a connection test and trust it")
    return PinnedClient(f"https://{ip}:{port}", pin, timeout=timeout)


def presented(targets: list[tuple[str, int]]) -> tuple[dict[str, str], list[str]]:
    """Fingerprints the devices present now (nothing is sent), and the ones that did not answer."""
    out, down = {}, []
    for ip, p in targets:
        try:
            out[pin_key(ip, p)] = presented_fingerprint(f"https://{ip}:{p}", timeout=8)
        except OSError as e:
            down.append(f"{ip}:{p} not reachable ({type(e).__name__}: {str(e)[:100]})")
    return out, down


def precheck(db: Session, name: str, creds: dict) -> tuple[bool, str, dict, list[tuple[str, int]]]:
    """The common start of a connection test: address set, firewall in step, certificates trusted."""
    t = TARGETS[name]
    targets = configured(db, name)
    if not targets:
        return False, f"Enter the {t.label} address first", {}, []
    blocked = [x for x in targets if x not in applied(db, name)]
    if blocked:
        return False, (f"The firewall is being updated for {fmt(blocked)} (within a minute of saving). Test again "
                       "shortly; if this stays, check that cs-firewall-sync runs on the server"), {}, targets
    pres, down = presented(targets)
    if not pres:
        return False, f"{t.label} did not answer: " + "; ".join(down), {}, targets
    mismatch = [k for k, fp in pres.items() if (creds.get(k) or "").replace(":", "").lower() != fp]
    extra = {"presented": pres, "pinned_match": not mismatch}
    if mismatch:
        return False, (f"Compare the certificate fingerprint shown with {t.label}, then trust it. Nothing is sent "
                       "until its certificate is trusted."), extra, targets
    return True, "; ".join(down), extra, [x for x in targets if pin_key(*x) in pres]


# -- Alerts and status ---------------------------------------------------------------------------------------------

def checkpoint(db: Session, source: str, backfill: timedelta) -> datetime:
    last = db.execute(select(func.max(Alert.ts)).where(Alert.source == source)).scalar_one_or_none()
    floor = datetime.now(UTC) - timedelta(days=2)
    return max(last, floor) if last else datetime.now(UTC) - backfill


STORE_CHUNK = 500      # rows per INSERT: PostgreSQL takes at most 65,535 values in one statement


def store_alerts(db: Session, rows: list[dict]) -> int:
    """Store alerts once each; returns how many were new. In chunks: one statement with every row of a busy
    quarter of an hour passes the limit of values, fails, and the connector then never gets past that time."""
    new = 0
    for i in range(0, len(rows), STORE_CHUNK):
        res = db.execute(insert(Alert).values(rows[i:i + STORE_CHUNK])
                         .on_conflict_do_nothing(index_elements=["source", "external_id", "customer_id"])
                         .returning(Alert.id))
        new += len(res.all())
    return new


def set_status(db: Session, name: str, *, error: str | None = None, detail: dict | None = None) -> None:
    now = datetime.now(UTC)
    values: dict[str, Any] = {"name": name, "last_attempt": now}
    if error is None:
        values.update(last_success=now, last_error=None, detail=detail or {})
    else:
        values["last_error"] = error[:500]
    stmt = insert(ConnectorStatus).values(**values)
    db.execute(stmt.on_conflict_do_update(index_elements=["name", "customer_id"],
                                          set_={k: v for k, v in values.items() if k != "name"}))
    db.commit()


def external_id(*parts: Any) -> str:
    return hashlib.sha256("|".join(str(p) for p in parts).encode()).hexdigest()[:40]


PASS_ERRORS: dict = {}      # per customer: why the last incident pass failed, until one succeeds


def pass_error(out: dict | None) -> str | None:
    """Why an incident pass (incidents.run) did not do all of its work, from its result."""
    return "; ".join(str(out[k]) for k in ("verdict_error", "scoring_error") if (out or {}).get(k)) or None


def incidents_after(db: Session, new: int) -> None:
    if not new:
        return
    from ..db import scope_of
    who = scope_of(db)
    try:
        from .. import incidents
        err = pass_error(incidents.run(db))
    except Exception as exc:  # noqa: BLE001 (a failure here must not mark the connector as down)
        db.rollback()
        log.warning("incident run failed: %s", exc)
        err = f"incidents: {type(exc).__name__}: {str(exc)[:200]}"
    # The feed itself works, so the source stays "connected"; Platform health shows this as its own problem.
    if err:
        PASS_ERRORS[who] = err
    else:
        PASS_ERRORS.pop(who, None)


# -- The connector loop ----------------------------------------------------------------------------------------------

def heartbeat_file(name: str) -> str:
    return f"/tmp/{name}.heartbeat"   # noqa: S108  (the container's private tmpfs)


def healthy(name: str) -> bool:
    try:
        return time.time() - os.path.getmtime(heartbeat_file(name)) < 600
    except OSError:
        return False


def one_pass(db: Session, name: str, state: dict, poll, test, poll_seconds: int = 60, ready=None) -> None:
    """One customer's turn (db works for that customer): answer a connection test, re-read credentials after a
    change, and poll when switched on and due. state is that customer's own: creds, version, last_poll."""
    from .. import integrations
    from ..vault import VaultError, read_kv
    r = integrations.take_test(db, name)
    if r is not None:
        try:
            ok, msg, extra = test(db)
        except Exception as exc:  # noqa: BLE001 (shown on the card)
            ok, msg, extra = False, f"{type(exc).__name__}: {str(exc)[:300]}", {}
        integrations.report_test(db, r, ok, msg, **extra)
        log.info("%s: connection test %s: %s", name, "passed" if ok else "failed", msg)
    row = integrations.Integration.find(db, name)
    version = row.secret_updated_at if row else None
    if version != state["version"]:
        state["version"], state["creds"] = version, None
    on = bool(row and row.enabled and row.secret_fields and (ready(db) if ready else wanted(db, name)))
    if not on or time.monotonic() - state["last_poll"] < poll_seconds:
        return
    state["last_poll"] = time.monotonic()
    try:
        if state["creds"] is None:
            state["creds"] = read_kv(integrations.vault_path(db, name))
        detail = poll(db, state["creds"])
        from ..db import scope_of
        if PASS_ERRORS.get(scope_of(db)) and isinstance(detail, dict):
            detail = {**detail, "correlation_error": PASS_ERRORS[scope_of(db)]}
        set_status(db, name, detail=detail)
        if detail.get("new_alerts"):
            log.info("%s: %s", name, detail)
    except (PinError, PermissionError, VaultError) as exc:
        db.rollback()
        state["creds"] = None
        set_status(db, name, error=f"{type(exc).__name__}: {exc}")
        log.warning("%s: %s", name, exc)
    except Exception as exc:  # noqa: BLE001 (status shows the error; keep running)
        db.rollback()
        set_status(db, name, error=f"{type(exc).__name__}: {str(exc)[:400]}")
        log.warning("%s pass failed: %s", name, exc)


def new_state() -> dict:
    return {"creds": None, "version": None, "last_poll": -1e12}


def loop(name: str, poll, test, poll_seconds: int = 60, ready=None) -> None:
    """Go through the active customers again and again; each gets its turn (one_pass) inside its own scope, so what
    is read and stored belongs to that customer, with its own credentials and its own schedule.

    poll(db, creds) -> dict (status detail);  test(db) -> (ok, message, extra);  ready(db) -> bool (default: a LAN
    address is set)."""
    from .. import integrations
    from ..db import _sessionmaker, customer_scope
    states: dict[int, dict] = {}
    while True:
        try:
            with open(heartbeat_file(name), "w") as f:
                f.write(str(time.time()))
        except OSError:
            pass
        try:
            with _sessionmaker()() as db:
                customers = integrations.customer_ids(db)
        except Exception as exc:  # noqa: BLE001 (database restart and the like)
            log.warning("%s: %s", name, exc)
            customers = []
        for cid in customers:
            try:
                with customer_scope(cid), _sessionmaker()() as db:
                    one_pass(db, name, states.setdefault(cid, new_state()), poll, test, poll_seconds, ready)
            except Exception as exc:  # noqa: BLE001 (one customer's failure must not stop the others)
                log.warning("%s: %s", name, exc)
        integrations.wait(10, (name,))
