"""Integrations page: switch each integration on or off, set credentials (stored in OpenBao, never returned),
change its settings, and test the connection. connectors.manage only; every change is audited without values."""

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from .. import audit
from .. import integrations as ig
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..schemas import IntegrationSwitchIn, IntegrationValuesIn
from ..vault import VaultError, write_kv

router = APIRouter(prefix="/integrations", tags=["integrations"])
PERM = "connectors.manage"


def _kind(name: str) -> ig.Kind:
    k = ig.BY_NAME.get(name)
    if k is None:
        raise Problem(404, "Unknown integration")
    return k


def _card(db: Session, k: ig.Kind) -> dict:
    r = db.get(ig.Integration, k.name)
    return {
        "name": k.name, "label": k.label, "category": k.category, "about": k.about, "available": k.available,
        "planned": k.planned or None, "notes": list(k.notes), "worker": k.worker or None,
        "fields": [{"key": f.key, "label": f.label, "secret": f.secret, "kind": f.kind, "required": f.required,
                    "help": f.help, "min": f.min, "max": f.max} for f in k.fields],
        "enabled": r.enabled if r else k.available,
        "settings": {f.key: (r.settings or {}).get(f.key) for f in k.fields if not f.secret} if r else {},
        "secrets_set": sorted(r.secret_fields) if r else [],
        "secret_updated_at": r.secret_updated_at if r else None,
        "secret_updated_by": r.secret_updated_by if r else None,
        "test_requested_at": r.test_requested_at if r else None,
        "test_result": r.test_result if r else None,
        "status": ig.status(db, k) if k.available else None,
    }


def _audit(db: Session, request: Request, p: Principal, action: str, name: str, details: dict) -> None:
    audit.record(db, action, actor_id=p.user.id, actor=p.user.username, object_type="integration", object_id=name,
                 ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None), details=details)


@router.get("")
def list_integrations(p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    return [_card(db, k) for k in ig.CATALOGUE]


@router.put("/{name}/enabled")
def switch(name: str, body: IntegrationSwitchIn, request: Request, p: Principal = Depends(require(PERM)),
           db: Session = Depends(get_db)):
    k = _kind(name)
    if not k.available:
        raise Problem(409, f"{k.label} is not available yet")
    r = ig.row(db, name)
    if r.enabled != body.enabled:
        r.enabled, r.updated_at, r.updated_by = body.enabled, datetime.now(UTC), p.user.username
        _audit(db, request, p, "integration.enable" if body.enabled else "integration.disable", name, {})
    db.commit()
    return _card(db, k)


def _validate(k: ig.Kind, values: dict) -> dict:
    unknown = set(values) - {f.key for f in k.fields}
    if unknown:
        raise Problem(400, f"Unknown fields: {', '.join(sorted(unknown))}")
    out = {}
    for key, v in values.items():
        f = next(f for f in k.fields if f.key == key)
        if f.kind == "int":
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise Problem(400, f"{f.label} must be a number") from None
            if (f.min is not None and v < f.min) or (f.max is not None and v > f.max):
                raise Problem(400, f"{f.label} must be between {f.min} and {f.max}")
        else:
            v = str(v).strip()
            if len(v) > 500 or any(c in v for c in "\r\n\0"):
                raise Problem(400, f"{f.label} is not valid")
        out[key] = v
    return out


@router.put("/{name}/credentials")
def set_credentials(name: str, body: IntegrationValuesIn, request: Request, p: Principal = Depends(require(PERM)),
                    db: Session = Depends(get_db)):
    """Store credential and account fields in OpenBao (kv/connectors/<name>); blank fields keep their value."""
    k = _kind(name)
    if not k.available or not any(f.secret for f in k.fields):
        raise Problem(409, f"{k.label} has no credentials to set here")
    cred_keys = {f.key for f in k.fields if f.kind != "int"}
    values = _validate(k, {key: v for key, v in body.values.items() if str(v).strip()})
    if set(values) - cred_keys:
        raise Problem(400, "Use the settings form for non-credential fields")
    if not values:
        raise Problem(400, "Nothing to store")
    try:
        stored = write_kv(f"connectors/{name}", values)
    except VaultError as e:
        raise Problem(503, f"Could not store the credentials in OpenBao: {e}") from None
    r = ig.row(db, name)
    now = datetime.now(UTC)
    r.secret_fields, r.secret_updated_at, r.secret_updated_by = stored, now, p.user.username
    r.test_requested_at, r.test_requested_by, r.updated_at, r.updated_by = now, p.user.username, now, p.user.username
    _audit(db, request, p, "integration.credentials", name, {"fields": sorted(values)})   # names, never values
    db.commit()
    return _card(db, k)


@router.put("/{name}/settings")
def set_settings(name: str, body: IntegrationValuesIn, request: Request, p: Principal = Depends(require(PERM)),
                 db: Session = Depends(get_db)):
    k = _kind(name)
    allowed = {f.key for f in k.fields if f.kind == "int"}
    if set(body.values) - allowed:
        raise Problem(400, "Only settings fields can be changed here")
    values = _validate(k, body.values)
    r = ig.row(db, name)
    changes = {key: [(r.settings or {}).get(key), v] for key, v in values.items() if (r.settings or {}).get(key) != v}
    if changes:
        r.settings = {**(r.settings or {}), **values}
        r.updated_at, r.updated_by = datetime.now(UTC), p.user.username
        _audit(db, request, p, "integration.settings", name, changes)
    db.commit()
    return _card(db, k)


@router.post("/{name}/test", status_code=202)
def test(name: str, request: Request, p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    k = _kind(name)
    if not k.available:
        raise Problem(409, f"{k.label} is not available yet")
    r = ig.row(db, name)
    r.test_requested_at, r.test_requested_by = datetime.now(UTC), p.user.username
    _audit(db, request, p, "integration.test", name, {})
    db.commit()
    return _card(db, k)


@router.post("/{name}/trust-certificates")
def trust_certificates(name: str, request: Request, p: Principal = Depends(require(PERM)),
                       db: Session = Depends(get_db)):
    """Pin the certificates the last connection test saw (Wazuh). The administrator compares them first."""
    k = _kind(name)
    r = db.get(ig.Integration, name)
    presented = ((r.test_result or {}).get("presented") or {}) if r else {}
    if not presented:
        raise Problem(409, "Run a connection test first: it shows the certificates to trust")
    try:
        write_kv(f"connectors/{name}", presented)
    except VaultError as e:
        raise Problem(503, f"Could not store the certificates in OpenBao: {e}") from None
    now = datetime.now(UTC)
    r.secret_fields = sorted(set(r.secret_fields or []) | set(presented))
    r.secret_updated_at, r.secret_updated_by = now, p.user.username
    r.test_requested_at, r.test_requested_by = now, p.user.username
    _audit(db, request, p, "integration.trust_certificates", name, presented)   # fingerprints are not secret
    db.commit()
    return _card(db, k)
