"""Integrations page: add integrations from templates, edit and remove them, switch each on or off, set credentials
(stored in OpenBao, never returned), change settings and test the connection. connectors.manage only; every change
is audited without secret values.

The console never opens internet access: a new destination is only requested here and must be approved on the
server (deploy step 35), which adds it to the egress proxy allowlist for the intel worker.
"""

import re
import urllib.parse
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy import delete
from sqlalchemy.orm import Session

from .. import audit
from .. import integrations as ig
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Indicator
from ..schemas import IntegrationCreateIn, IntegrationSwitchIn, IntegrationValuesIn
from ..vault import VaultError, delete_kv, write_kv

router = APIRouter(prefix="/integrations", tags=["integrations"])
PERM = "connectors.manage"


def _field(f: ig.Field) -> dict:
    return {"key": f.key, "label": f.label, "secret": f.secret, "kind": f.kind, "required": f.required,
            "help": f.help, "min": f.min, "max": f.max, "vault": f.in_vault, "default": f.default,
            "options": list(f.options)}


def _template(k: ig.Kind, taken: set[str]) -> dict:
    return {"name": k.name, "label": k.label, "category": k.category, "about": k.about, "available": k.available,
            "planned": k.planned or None, "hosts": list(k.hosts), "notes": list(k.notes),
            "fields": [_field(f) for f in k.fields], "lookups": list(k.lookup_kinds), "feed": k.feed,
            "added": k.name in taken and not k.multiple}


def _card(db: Session, name: str, k: ig.Kind, r: ig.Integration | None) -> dict:
    st = ig.settings(db, name)
    hosts = ig.hosts_for(k, st)
    return {
        "name": name, "template": k.name, "label": (r.label if r and r.label else k.label), "category": k.category,
        "about": k.about, "available": k.available, "removable": k.addable, "planned": k.planned or None,
        "notes": list(k.notes), "worker": k.worker or None, "fields": [_field(f) for f in k.fields],
        "enabled": r.enabled if r else k.available,
        "settings": {f.key: st.get(f.key) for f in k.fields if not f.in_vault},
        "secrets_set": sorted(r.secret_fields) if r else [],
        "secret_updated_at": r.secret_updated_at if r else None,
        "secret_updated_by": r.secret_updated_by if r else None,
        "test_requested_at": r.test_requested_at if r else None,
        "test_result": r.test_result if r else None,
        "status": ig.status(db, k, name) if k.available else None,
        "egress": [{"host": h, "status": s} for h, s in ig.egress_state(db, hosts).items()] if k.addable else [],
        "lookups": list(k.lookup_kinds), "feed": k.feed,
        "created_by": r.created_by if r else None, "created_at": r.created_at if r else None,
    }


def _get(db: Session, name: str) -> tuple[ig.Kind, ig.Integration | None]:
    k = ig.kind_of(db, name)
    if k is None:
        raise Problem(404, "Unknown integration")
    return k, db.get(ig.Integration, name)


def _audit(db: Session, request: Request, p: Principal, action: str, name: str, details: dict) -> None:
    audit.record(db, action, actor_id=p.user.id, actor=p.user.username, object_type="integration", object_id=name,
                 ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None), details=details)


@router.get("")
def list_integrations(p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    items = ig.instances(db)
    taken = {k.name for _, k, _ in items}
    return {"integrations": [_card(db, n, k, r) for n, k, r in items],
            "templates": [_template(k, taken) for k in ig.CATALOGUE if k.addable or not k.available]}


def _url(value: str) -> str:
    u = urllib.parse.urlsplit(value)
    host = (u.hostname or "").lower()
    if u.scheme != "https" or u.username or u.password or u.port not in (None, 443):
        raise Problem(400, "The feed URL must be https:// on the standard port, without a user name or password")
    if not ig.HOST_RE.match(host):
        raise Problem(400, "The feed URL must name a public host (not an IP address)")
    return value


def _validate(k: ig.Kind, values: dict, vault: bool) -> dict:
    """Check values for the credentials form (vault=True) or the settings form (vault=False)."""
    fields = {f.key: f for f in k.fields if f.in_vault == vault}
    unknown = set(values) - set(fields)
    if unknown:
        raise Problem(400, f"Unknown fields: {', '.join(sorted(unknown))}")
    out: dict = {}
    for key, v in values.items():
        f = fields[key]
        if f.kind in ("int", "bool"):
            try:
                v = int(v)
            except (TypeError, ValueError):
                raise Problem(400, f"{f.label} must be a number") from None
            lo, hi = (0, 1) if f.kind == "bool" else (f.min, f.max)
            if (lo is not None and v < lo) or (hi is not None and v > hi):
                raise Problem(400, f"{f.label} must be between {lo} and {hi}")
        else:
            v = str(v).strip()
            if len(v) > 500 or any(c in v for c in "\r\n\0"):
                raise Problem(400, f"{f.label} is not valid")
            if f.kind == "select" and v not in f.options:
                raise Problem(400, f"{f.label} must be one of {', '.join(f.options)}")
            if f.kind == "url" and v:
                v = _url(v)
            if f.key == "header_name" and v and not re.fullmatch(r"[A-Za-z0-9-]{1,64}", v):
                raise Problem(400, "The header name may only contain letters, digits and dashes")
        out[key] = v
    return out


def _store_secret(db: Session, name: str, values: dict, by: str) -> None:
    try:
        stored = write_kv(f"connectors/{name}", values)
    except VaultError as e:
        raise Problem(503, f"Could not store the credentials in OpenBao: {e}") from None
    r = ig.row(db, name)
    now = datetime.now(UTC)
    r.secret_fields, r.secret_updated_at, r.secret_updated_by = stored, now, by
    r.test_requested_at, r.test_requested_by, r.updated_at, r.updated_by = now, by, now, by


def _label(value: str | None, default: str) -> str:
    v = (value or "").strip() or default
    if len(v) > 80 or any(c in v for c in "\r\n\0<>"):
        raise Problem(400, "The name is not valid")
    return v


@router.post("", status_code=201)
def add_integration(body: IntegrationCreateIn, request: Request, p: Principal = Depends(require(PERM)),
                    db: Session = Depends(get_db)):
    k = ig.BY_NAME.get(body.template)
    if k is None:
        raise Problem(404, "Unknown template")
    if not k.available:
        raise Problem(409, f"{k.label} is not available yet")
    if not k.addable:
        raise Problem(409, f"{k.label} is built in")
    if k.multiple:
        n = 1 + max([int(m.group(1)) for r in ig.added(db, k.name)
                     if (m := re.fullmatch(rf"{k.name}-(\d+)", r.name))], default=0)
        name = f"{k.name}-{n}"
    else:
        name = k.name
        if db.get(ig.Integration, name) is not None:
            raise Problem(409, f"{k.label} is already added; edit it instead")
    settings = _validate(k, body.values, vault=False)
    creds = _validate(k, {key: v for key, v in body.credentials.items() if str(v).strip()}, vault=True)
    missing = [f.label for f in k.fields if f.required and f.key not in (creds if f.in_vault else settings)]
    if missing:
        raise Problem(400, f"Required: {', '.join(missing)}")
    now = datetime.now(UTC)
    r = ig.Integration(name=name, template=k.name, label=_label(body.label, k.label), enabled=True,
                       settings=settings, secret_fields=[], created_at=now, created_by=p.user.username,
                       updated_at=now, updated_by=p.user.username, test_requested_at=now,
                       test_requested_by=p.user.username)
    db.add(r)
    db.flush()
    if creds:
        _store_secret(db, name, creds, p.user.username)
    hosts = ig.hosts_for(k, ig.settings(db, name))
    ig.request_egress(db, hosts, p.user.username)
    _audit(db, request, p, "integration.add", name, {"template": k.name, "label": r.label, "settings": settings,
                                                     "credential_fields": sorted(creds), "hosts": list(hosts)})
    db.commit()
    return _card(db, name, k, r)


@router.delete("/{name}")
def remove_integration(name: str, request: Request, p: Principal = Depends(require(PERM)),
                       db: Session = Depends(get_db)):
    """Remove an added integration: its stored credentials (all versions) and the indicators it imported.
    Lookup results already shown in incidents stay. Built-in integrations can only be switched off."""
    k, r = _get(db, name)
    if not k.addable or r is None:
        raise Problem(409, f"{k.label} is built in; switch it off instead")
    if r.secret_fields:
        try:
            delete_kv(f"connectors/{name}")
        except VaultError as e:
            raise Problem(503, f"Could not remove the credentials from OpenBao: {e}") from None
    removed = db.execute(delete(Indicator).where(Indicator.source == name)).rowcount
    db.execute(delete(ig.FeedStatus).where(ig.FeedStatus.source == name))
    db.delete(r)
    _audit(db, request, p, "integration.remove", name, {"template": k.name, "label": r.label,
                                                        "indicators_removed": removed})
    db.commit()
    return {"removed": name}


@router.put("/{name}/enabled")
def switch(name: str, body: IntegrationSwitchIn, request: Request, p: Principal = Depends(require(PERM)),
           db: Session = Depends(get_db)):
    k, _ = _get(db, name)
    if not k.available:
        raise Problem(409, f"{k.label} is not available yet")
    r = ig.row(db, name)
    if r.enabled != body.enabled:
        r.enabled, r.updated_at, r.updated_by = body.enabled, datetime.now(UTC), p.user.username
        _audit(db, request, p, "integration.enable" if body.enabled else "integration.disable", name, {})
    db.commit()
    return _card(db, name, k, r)


@router.put("/{name}/credentials")
def set_credentials(name: str, body: IntegrationValuesIn, request: Request, p: Principal = Depends(require(PERM)),
                    db: Session = Depends(get_db)):
    """Store credential and account fields in OpenBao (kv/connectors/<name>); blank fields keep their value."""
    k, _ = _get(db, name)
    if not k.available or not any(f.in_vault for f in k.fields):
        raise Problem(409, f"{k.label} has no credentials to set here")
    values = _validate(k, {key: v for key, v in body.values.items() if str(v).strip()}, vault=True)
    if not values:
        raise Problem(400, "Nothing to store")
    _store_secret(db, name, values, p.user.username)
    _audit(db, request, p, "integration.credentials", name, {"fields": sorted(values)})   # names, never values
    db.commit()
    return _card(db, name, k, db.get(ig.Integration, name))


@router.put("/{name}/settings")
def set_settings(name: str, body: IntegrationValuesIn, request: Request, p: Principal = Depends(require(PERM)),
                 db: Session = Depends(get_db)):
    k, _ = _get(db, name)
    values = dict(body.values)
    label = values.pop("label", None)
    if label is not None and not k.addable:
        raise Problem(400, "Built-in integrations keep their name")
    values = _validate(k, values, vault=False)
    r = ig.row(db, name)
    old = ig.settings(db, name)
    changes = {key: [old.get(key), v] for key, v in values.items() if old.get(key) != v}
    if label is not None and _label(str(label), k.label) != r.label:
        changes["label"] = [r.label, _label(str(label), k.label)]
        r.label = changes["label"][1]
    if changes:
        r.settings = {**(r.settings or {}), **values}
        r.updated_at, r.updated_by = datetime.now(UTC), p.user.username
        if k.addable:
            ig.request_egress(db, ig.hosts_for(k, ig.settings(db, name)), p.user.username)
            r.test_requested_at, r.test_requested_by = r.updated_at, p.user.username
        _audit(db, request, p, "integration.settings", name, changes)
    db.commit()
    return _card(db, name, k, r)


@router.post("/{name}/test", status_code=202)
def test(name: str, request: Request, p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    k, _ = _get(db, name)
    if not k.available:
        raise Problem(409, f"{k.label} is not available yet")
    r = ig.row(db, name)
    r.test_requested_at, r.test_requested_by = datetime.now(UTC), p.user.username
    _audit(db, request, p, "integration.test", name, {})
    db.commit()
    return _card(db, name, k, r)


@router.post("/{name}/trust-certificates")
def trust_certificates(name: str, request: Request, p: Principal = Depends(require(PERM)),
                       db: Session = Depends(get_db)):
    """Pin the certificates the last connection test saw (Wazuh). The administrator compares them first."""
    k, r = _get(db, name)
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
    return _card(db, name, k, r)
