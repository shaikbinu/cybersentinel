"""Integrations page: add integrations from templates, edit and remove them, switch each on or off, set credentials
(stored in OpenBao, never returned), change settings and test the connection. connectors.manage only; every change
is audited without secret values.

A new internet destination is requested when an integration is added. An administrator approves it here with a
fresh MFA code (a different administrator than the requester when there is more than one); the root-owned host
helper (cs-egress-sync) then copies valid approved host names into the egress proxy allowlist, which applies to the
intel worker only. Step 35 on the server does the same from the command line.
"""

import json
import re
import urllib.parse
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from .. import audit, rbac
from .. import integrations as ig
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Customer, EgressHost, FeedItem, Indicator, User
from ..schemas import EgressApproveIn, IntegrationCreateIn, IntegrationSwitchIn, IntegrationValuesIn
from ..security import decrypt_totp_secret, verify_totp
from ..vault import VaultError, delete_kv, write_kv

router = APIRouter(prefix="/integrations", tags=["integrations"])
_AD_USER = re.compile(r"[A-Za-z0-9._-]{1,64}@[A-Za-z0-9.-]{1,200}|[A-Za-z0-9.-]{1,64}\\[A-Za-z0-9._-]{1,64}")
PERM = "connectors.manage"
# LAN devices polled over HTTPS; the server firewall follows their address (connectors/lan.py)
_LAN = ("fortigate", "clear_ndr", "paloalto", "veeam")
_FIREWALLED = (*_LAN, "wazuh")   # a changed address also changes the server firewall: fresh MFA code, audited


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
        "enabled": r.enabled if r else (k.available and not k.opt_in),
        "settings": {f.key: st.get(f.key) for f in k.fields if not f.in_vault},
        "secrets_set": sorted(r.secret_fields) if r else [],
        "secret_updated_at": r.secret_updated_at if r else None,
        "secret_updated_by": r.secret_updated_by if r else None,
        "test_requested_at": r.test_requested_at if r else None,
        "test_result": r.test_result if r else None,
        "status": ig.status(db, k, name) if k.available else None,
        "egress": ([{"host": h, "status": s} for h, s in ig.egress_state(db, hosts).items()]
                   if k.addable or k.name in ig.OWN_EGRESS else []),
        "lookups": list(k.lookup_kinds), "feed": k.feed,
        "created_by": r.created_by if r else None, "created_at": r.created_at if r else None,
        "firewall": (_firewall(r) if k.name == "active_directory"
                     else _lan_firewall(db, k.name) if k.name in _LAN else None),
    }


def _firewall(r: ig.Integration | None) -> dict:
    """What the server firewall currently allows for the AD collector (reported by cs-firewall-sync)."""
    from ..connectors import ad
    st = (r.settings or {}) if r else {}
    try:
        wanted = ad.parse_dcs(st.get("dcs") or "")
    except ValueError:
        wanted = []
    applied = list(st.get("firewall_dcs") or [])
    return {"applied": applied, "applied_at": st.get("firewall_at"), "ports": [389, 636],
            "in_sync": sorted(wanted) == sorted(applied)}


def _lan_firewall(db: Session, name: str) -> dict:
    """What the server firewall allows for a LAN connector (FortiGate, Clear NDR), reported by cs-firewall-sync."""
    from ..connectors import lan
    r = ig.Integration.find(db, name)
    st = (r.settings or {}) if r else {}
    applied = lan.applied(db, name)
    return {"applied": [f"{ip}:{p}" for ip, p in applied], "applied_at": st.get("firewall_at"), "ports": [],
            "in_sync": sorted(lan.configured(db, name)) == sorted(applied)}


def _view(db: Session, p: Principal) -> str:
    """Whose integrations this request works with. "all": there is one customer, so its own sources and the shared
    services sit on one page, as before. With more customers it is "client" (the customer the request works for:
    its own sources) or "platform" (provider staff who chose no customer: the services every customer shares)."""
    active = select(func.count()).select_from(Customer).where(Customer.active.is_(True))
    if db.execute(active).scalar_one() < 2:
        return "all"
    return "platform" if p.customer_id is None else "client"


def _refused(view: str, k: ig.Kind) -> str | None:
    """Why this kind of integration is not on the page in this view; None when it is."""
    if view == "client" and k.shared:
        return f"{k.label} is shared by all clients: choose All clients to change it"
    if view == "platform" and not k.shared:
        return f"{k.label} belongs to one client: choose the client first"
    return None


def _allow(db: Session, p: Principal, k: ig.Kind) -> None:
    why = _refused(_view(db, p), k)
    if why is None:
        return
    if p.user.org == rbac.CUSTOMER:      # a client's own staff never see the shared services
        raise Problem(404, "Unknown integration")
    raise Problem(409, why)


def _get(db: Session, name: str, p: Principal) -> tuple[ig.Kind, ig.Integration | None]:
    k = ig.kind_of(db, name)
    if k is None:
        raise Problem(404, "Unknown integration")
    _allow(db, p, k)
    return k, ig.Integration.find(db, name)


def _audit(db: Session, request: Request, p: Principal, action: str, name: str, details: dict,
           outcome: str = "success") -> None:
    audit.record(db, action, outcome=outcome, actor_id=p.user.id, actor=p.user.username, object_type="integration",
                 object_id=name, ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details=details)


def _admins(db: Session) -> list[str]:
    users = db.execute(select(User).where(User.disabled.is_(False))).scalars()
    return [u.username for u in users if PERM in rbac.permissions_for(u.role_codes)]


def _egress_rows(db: Session, p: Principal) -> list[dict]:
    users = ig.egress_users(db)
    second = len(_admins(db)) >= 2
    out = []
    for e in db.execute(select(EgressHost).order_by(EgressHost.status, EgressHost.host)).scalars():
        why = ig.egress_host_allowed(e.host)
        if why is None and second and e.requested_by == p.user.username and e.status != "approved":
            why = "Another administrator must approve a destination you requested"
        out.append({"host": e.host, "status": e.status, "requested_by": e.requested_by, "requested_at": e.requested_at,
                    "decided_by": e.decided_by, "decided_at": e.decided_at, "used_by": users.get(e.host, []),
                    "can_approve": why is None, "why_not": why})
    return out


@router.get("/egress")
def list_egress(p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    return {"hosts": _egress_rows(db, p), "max": ig.MAX_EGRESS_HOSTS,
            "note": "Approved hosts are reachable by the intel worker only, within a minute of approval."}


def _egress_get(db: Session, host: str) -> EgressHost:
    e = db.get(EgressHost, host.lower())
    if e is None:
        raise Problem(404, "No integration requested this destination")
    return e


@router.post("/egress/{host}/approve")
def approve_egress(host: str, body: EgressApproveIn, request: Request, p: Principal = Depends(require(PERM)),
                   db: Session = Depends(get_db)):
    """Approve a destination that was refused, revoked or asked for by a client or a connector: administrator, fresh
    MFA code, a second administrator when there is one. (One an administrator saves is approved with the save.)"""
    e = _egress_get(db, host)
    why = ig.egress_host_allowed(e.host)
    if why:
        raise Problem(400, why)
    if e.requested_by == p.user.username and len(_admins(db)) >= 2:
        raise Problem(409, "Another administrator must approve a destination you requested")
    if e.status != "approved" and len(ig.approved_hosts(db)) >= ig.MAX_EGRESS_HOSTS:
        raise Problem(409, f"At most {ig.MAX_EGRESS_HOSTS} destinations can be approved; revoke one first")
    u = p.user
    step = verify_totp(decrypt_totp_secret(u.totp_secret_enc, str(u.id)), body.code, u.totp_last_step) \
        if u.totp_secret_enc else None
    if step is None:
        _audit_egress(db, request, p, "egress.approve", e.host, {"reason": "invalid MFA code"}, outcome="failure")
        db.commit()
        raise Problem(401, "Invalid authentication code")
    u.totp_last_step = step                     # the code cannot be used again
    e.status, e.decided_at, e.decided_by = "approved", datetime.now(UTC), u.username
    _audit_egress(db, request, p, "egress.approved", e.host, {"on": "console", "mfa": True,
                                                              "requested_by": e.requested_by})
    db.commit()
    return {"hosts": _egress_rows(db, p)}


@router.post("/egress/{host}/refuse")
def refuse_egress(host: str, request: Request, p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    """Refuse a waiting destination or revoke an approved one (removed from the proxy within a minute)."""
    e = _egress_get(db, host)
    was = e.status
    e.status, e.decided_at, e.decided_by = "rejected", datetime.now(UTC), p.user.username
    _audit_egress(db, request, p, "egress.revoked" if was == "approved" else "egress.rejected", e.host,
                  {"on": "console", "was": was})
    db.commit()
    return {"hosts": _egress_rows(db, p)}


def _egress(db: Session, request: Request, p: Principal, hosts: tuple[str, ...]) -> None:
    """The destinations of an integration that was just saved. The administrator typed them in, so they are approved
    in the same step and recorded; they can be revoked under Internet access. A client's own staff never approve
    internet access for the shared platform: theirs wait for the provider."""
    mine = p.user.org != rbac.CUSTOMER
    for h in ig.request_egress(db, tuple(hosts), p.user.username, approve=mine):
        _audit_egress(db, request, p, "egress.approved", h, {"on": "console", "with": "the integration was saved"})


def _audit_egress(db: Session, request: Request, p: Principal, action: str, host: str, details: dict,
                  outcome: str = "success") -> None:
    audit.record(db, action, outcome=outcome, actor_id=p.user.id, actor=p.user.username, object_type="egress_host",
                 object_id=host, ip=client_ip(request), trace_id=getattr(request.state, "trace_id", None),
                 details=details)


@router.get("")
def list_integrations(p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    view = _view(db, p)
    items = [(n, k, r) for n, k, r in ig.instances(db) if _refused(view, k) is None]
    taken = {k.name for _, k, _ in items}
    client = db.get(Customer, p.customer_id) if view == "client" else None
    return {"integrations": [_card(db, n, k, r) for n, k, r in items],
            "templates": [_template(k, taken) for k in ig.CATALOGUE
                          if (k.addable or not k.available) and _refused(view, k) is None],
            # collecting: every worker takes each customer in turn now; kept for the page, which reads it
            "scope": {"view": view, "client": client.name if client else None, "collecting": True}}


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
            if k.name == "oci" and f.key == "private_key":
                v = _private_key(v)
            if k.name == "gcp" and f.key == "service_account_key":
                v = _service_account_key(v)
            limit = (1000 if f.key in ("webhook_url", "access_token")
                     else 8000 if f.key in ("private_key", "service_account_key") else 500)
            if len(v) > limit or any(c in v for c in "\r\n\0"):
                raise Problem(400, f"{f.label} is not valid")
            if k.name in ("azure", "oci", "aws", "gcp") and v:
                v = _cloud_value(k.name, f, v)
            if k.name == "teams" and f.key == "webhook_url" and v:
                from .. import notify
                try:
                    notify.webhook_host(v)
                except ValueError as e:
                    raise Problem(400, str(e)) from None
            if f.kind == "select" and v not in f.options:
                raise Problem(400, f"{f.label} must be one of {', '.join(f.options)}")
            if f.kind == "url" and v:
                v = _url(v)
            if k.name == "sentinelone" and f.key == "console_url" and v:
                host = (urllib.parse.urlsplit(v).hostname or "").lower()
                if not host.endswith(".sentinelone.net"):
                    raise Problem(400, "Enter the SentinelOne console address, for example "
                                       "https://usea1-company.sentinelone.net")
                v = f"https://{host}"
            if k.name in ("whatsapp", "email") and v:
                v = _channel_value(k.name, f, v)
            if k.name in ("m365", "email") and f.key in ("tenant_id", "client_id"):
                v = v.lower()
                if not re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", v):
                    raise Problem(400, f"The {f.label} is a GUID, for example 0a1b2c3d-1111-2222-3333-444455556666")
            if k.name == "m365" and f.key == "org_addresses" and v:
                v = _org_addresses(v)
            if k.name == "m365" and f.key == "never_use_accounts" and v:
                parts = [x.strip().lower() for x in v.split(",") if x.strip()]
                if len(parts) > 20 or not all(re.fullmatch(r"[a-z0-9._@'-]{3,128}", x) for x in parts):
                    raise Problem(400, "Enter at most 20 account addresses or name words (3+ characters), "
                                       "comma-separated")
                v = ", ".join(parts)
            if k.name in ("xposedornot", "hibp", "hudsonrock") and f.key == "domains" and v:
                parts = [x.strip().lower().strip(".") for x in v.split(",") if x.strip()]
                if len(parts) > 5 or not all(ig.HOST_RE.match(x) for x in parts):
                    raise Problem(400, "Enter up to 5 email domains, comma-separated, for example example.com")
                v = ", ".join(parts)
            if f.key == "header_name" and v and not re.fullmatch(r"[A-Za-z0-9-]{1,64}", v):
                raise Problem(400, "The header name may only contain letters, digits and dashes")
            if k.name == "active_directory" and f.key == "dcs":
                v = _dcs(v)
            if k.name in _LAN and f.key == "address":
                v = _lan_address(k.name, v)
            if k.name == "wazuh" and f.key == "address" and v:
                v = _wazuh_address(v)
            if f.key == "vdom" and v and not re.fullmatch(r"[A-Za-z0-9_.-]{1,31}", v):
                raise Problem(400, "The VDOM name may only contain letters, digits, dots, dashes and underscores")
            if k.name == "active_directory" and f.key == "domain":
                v = v.lower().strip(".")
                if not ig.HOST_RE.match(v) and not re.fullmatch(r"[a-z0-9-]{1,63}(\.[a-z0-9-]{1,63})+", v):
                    raise Problem(400, "Enter the domain's DNS name, for example corp.example.com")
            if k.name == "veeam" and f.key == "username" and not re.fullmatch(r"[A-Za-z0-9._@\\$-]{1,128}", v):
                raise Problem(400, "Enter the account as user, user@domain or DOMAIN\\user")
            if k.name == "active_directory" and f.key == "bind_user" and not _AD_USER.fullmatch(v):
                raise Problem(400, "Enter the account as user@domain or DOMAIN\\user")
        out[key] = v
    return out


_EMAIL = re.compile(r"[a-z0-9][a-z0-9._%+-]{0,63}@[a-z0-9.-]{1,190}\.[a-z]{2,63}")


def _channel_value(name: str, f: ig.Field, v: str) -> str:
    """Who a WhatsApp or email channel sends to, and how. Numbers and addresses are stored in one tidy form."""
    if f.key == "recipients" and name == "whatsapp":
        parts = [re.sub(r"[\s().-]", "", x).lstrip("+") for x in v.split(",") if x.strip()]
        if not parts or len(parts) > 5 or not all(re.fullmatch(r"[1-9][0-9]{7,14}", x) for x in parts):
            raise Problem(400, "Enter up to 5 numbers in international format, comma-separated, for example "
                               "971501234567")
        return ", ".join(dict.fromkeys(parts))
    if f.key == "recipients":
        parts = [x.strip().lower() for x in v.split(",") if x.strip()]
        if not parts or len(parts) > 10 or not all(_EMAIL.fullmatch(x) for x in parts):
            raise Problem(400, "Enter up to 10 email addresses, comma-separated")
        return ", ".join(dict.fromkeys(parts))
    if f.key == "sender":
        v = v.lower()
        if not _EMAIL.fullmatch(v):
            raise Problem(400, "Enter the mailbox to send from, for example soc-alerts@example.com")
    if f.key == "template_name" and not re.fullmatch(r"[a-z0-9_]{1,64}", v):
        raise Problem(400, "A template name has lower-case letters, digits and underscores only")
    if f.key == "template_language" and not re.fullmatch(r"[a-z]{2,3}(_[A-Z]{2})?", v):
        raise Problem(400, "Enter the template's language code, for example en or en_US")
    return v


def _private_key(value: str) -> str:
    """An OCI API private key as one line (the PEM is rebuilt when it is used). Checked before it is stored."""
    from .. import cloud_oci
    if len(value) > 12000:
        raise Problem(400, "The private key is too long")
    try:
        cloud_oci.pem(value)
    except ValueError as e:
        raise Problem(400, str(e)[:1].upper() + str(e)[1:]) from None
    return re.sub(r"\s+", " ", value)


def _service_account_key(value: str) -> str:
    """A Google Cloud service-account key file, kept as one line with only the three parts that are used. Checked
    before it is stored."""
    from .. import cloud_gcp
    if len(value) > 12000:
        raise Problem(400, "The key file is too long")
    try:
        return json.dumps(cloud_gcp.key(value), separators=(",", ":"))
    except ValueError as e:
        raise Problem(400, str(e)[:1].upper() + str(e)[1:]) from None


def _cloud_value(name: str, f: ig.Field, v: str) -> str:
    """Identifiers of a cloud account: GUIDs for Azure; OCIDs, key fingerprint and region for Oracle Cloud; key ID and
    regions for AWS; project IDs, organization and billing table for Google Cloud."""
    from .. import cloud_aws, cloud_azure, cloud_gcp, cloud_oci
    if name == "aws" and f.key == "access_key_id":
        v = v.upper()
        if not cloud_aws.KEY_ID.match(v):
            raise Problem(400, "The access key ID is 16 to 128 capital letters and digits, starting with A")
    if name == "aws" and f.key in ("region", "regions"):
        parts = [x.strip().lower() for x in v.split(",") if x.strip()]
        most = 1 if f.key == "region" else cloud_aws.MAX_REGIONS - 1
        if not parts or len(parts) > most or not all(cloud_aws.REGION.match(x) for x in parts):
            raise Problem(400, "Enter the region identifier, for example me-central-1"
                               + ("" if most == 1 else f" (at most {most}, comma-separated)"))
        v = ", ".join(parts)
    if name == "gcp" and f.key == "projects":
        parts = [x.strip().lower() for x in v.split(",") if x.strip()]
        if len(parts) > cloud_gcp.MAX_PROJECTS or not all(cloud_gcp.PROJECT.match(x) for x in parts):
            raise Problem(400, f"Enter at most {cloud_gcp.MAX_PROJECTS} project IDs, comma-separated, "
                               "for example my-project-123456")
        v = ", ".join(parts)
    if name == "gcp" and f.key == "organization" and not cloud_gcp.ORG.match(v):
        raise Problem(400, "The organization ID is a number, for example 123456789012")
    if name == "gcp" and f.key == "billing_table" and not cloud_gcp.TABLE.match(v):
        raise Problem(400, "Write the billing export table as project.dataset.table")
    if name == "azure" and f.key in ("tenant_id", "client_id"):
        v = v.lower()
        if not cloud_azure.GUID.match(v):
            raise Problem(400, f"The {f.label} is a GUID, for example 0a1b2c3d-1111-2222-3333-444455556666")
    if name == "azure" and f.key == "subscriptions":
        parts = [x.strip().lower() for x in v.split(",") if x.strip()]
        if len(parts) > cloud_azure.MAX_SUBS or not all(cloud_azure.GUID.match(x) for x in parts):
            raise Problem(400, f"Enter at most {cloud_azure.MAX_SUBS} subscription IDs (GUIDs), comma-separated")
        v = ", ".join(parts)
    if name == "oci" and f.key in ("tenancy", "user"):
        m = cloud_oci.OCID.match(v)
        if not m or m.group(1) != f.key:
            raise Problem(400, f"The {f.label} starts with ocid1.{f.key}.")
    if name == "oci" and f.key == "fingerprint":
        v = v.lower()
        if not cloud_oci.FINGERPRINT.match(v):
            raise Problem(400, "The fingerprint is 16 pairs of hexadecimal digits separated by colons")
    if name == "oci" and f.key in ("region", "cloudguard_region"):
        v = v.lower()
        if not cloud_oci.REGION.match(v):
            raise Problem(400, "Enter the region identifier, for example me-dubai-1")
    return v


def _org_addresses(value: str) -> str:
    """Public addresses or networks (IPv4 /16 or smaller, IPv6 /48 or smaller), at most 20."""
    from ..connectors import m365
    try:
        nets = m365.parse_networks(value)
    except ValueError:
        raise Problem(400, "Enter public addresses or networks, comma-separated, for example 203.0.113.10, "
                           "198.51.100.0/28") from None
    if len(nets) > 20:
        raise Problem(400, "At most 20 organisation addresses or networks")
    for n in nets:
        if not n.is_global or n.prefixlen < (16 if n.version == 4 else 48):
            raise Problem(400, f"{n} is not a public address or is too wide (IPv4 /16 or smaller)")
    return ", ".join(str(n) if n.num_addresses > 1 else str(n.network_address) for n in nets)


def _dcs(value: str) -> str:
    """Domain controller addresses: private IPv4 only (RFC 1918), at most four, in failover order."""
    from ..connectors import ad
    try:
        dcs = ad.parse_dcs(value)
    except ValueError:
        raise Problem(400, "Enter the domain controllers as IP addresses, separated by commas") from None
    if not dcs:
        raise Problem(400, "Enter at least one domain controller address")
    bad = [d for d in dcs if not ad.dc_allowed(d)]
    if bad:
        raise Problem(400, f"Only private network addresses (10.x, 172.16-31.x, 192.168.x) can be domain controllers: "
                           f"{', '.join(bad)}")
    if len(dcs) > ad.MAX_DCS:
        raise Problem(400, f"At most {ad.MAX_DCS} domain controllers")
    return ", ".join(dcs)


def _wazuh_address(value: str) -> str:
    """A client's own Wazuh server: one private IPv4 address (the ports are fixed: 9200 and 55000)."""
    from ..connectors import lan
    v = str(value).strip()
    if not lan.ip_allowed(v):
        raise Problem(400, "Enter the Wazuh server as one private network address (10.x, 172.16-31.x, 192.168.x), "
                           "without a port")
    return v


def _lan_address(name: str, value: str) -> str:
    """A LAN device address: private IPv4 only, optional :port, at most the connector's limit."""
    from ..connectors import lan
    t = lan.TARGETS[name]
    try:
        targets = lan.parse_targets(value, t.default_port)
    except ValueError:
        raise Problem(400, f"Enter the address as an IP address, with :port if it is not {t.default_port}") from None
    if not targets:
        raise Problem(400, f"Enter the {t.label} address")
    bad = [ip for ip, _ in targets if not lan.ip_allowed(ip)]
    if bad:
        raise Problem(400, "Only private network addresses (10.x, 172.16-31.x, 192.168.x) are allowed: "
                           + ", ".join(bad))
    if len(targets) > t.max:
        raise Problem(400, f"At most {t.max} address{'es' if t.max > 1 else ''}")
    return lan.fmt(targets)


def _fresh_mfa(db: Session, request: Request, p: Principal, code: str | None, name: str, action: str,
               what: str = "change network addresses") -> None:
    """A network change, or switching a response action on or off, needs a fresh MFA code (each code works once)."""
    u = p.user
    step = verify_totp(decrypt_totp_secret(u.totp_secret_enc, str(u.id)), code, u.totp_last_step) \
        if (u.totp_secret_enc and code) else None
    if step is None:
        _audit(db, request, p, action, name, {"reason": "invalid or missing MFA code"}, outcome="failure")
        db.commit()
        raise Problem(401, f"Enter a current authentication code to {what}")
    u.totp_last_step = step


def _store_secret(db: Session, name: str, values: dict, by: str) -> None:
    try:
        stored = write_kv(ig.vault_path(db, name), values)
    except VaultError as e:
        raise Problem(503, f"Could not store the credentials in OpenBao: {e}") from None
    r = ig.row(db, name)
    now = datetime.now(UTC)
    r.secret_fields, r.secret_updated_at, r.secret_updated_by = stored, now, by
    r.test_requested_at, r.test_requested_by, r.updated_at, r.updated_by = now, by, now, by


def _webhook_host(k: ig.Kind, creds: dict) -> dict:
    """A Teams webhook URL is kept in OpenBao; its host is recorded in the settings for the egress approval."""
    if k.name != "teams" or not creds.get("webhook_url"):
        return {}
    from .. import notify
    return {"webhook_host": notify.webhook_host(creds["webhook_url"])}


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
    _allow(db, p, k)
    if k.multiple:
        n = 1 + max([int(m.group(1)) for r in ig.added(db, k.name)
                     if (m := re.fullmatch(rf"{k.name}-(\d+)", r.name))], default=0)
        name = f"{k.name}-{n}"
    else:
        name = k.name
        if ig.Integration.find(db, name) is not None:
            raise Problem(409, f"{k.label} is already added; edit it instead")
    settings = _validate(k, body.values, vault=False)
    creds = _validate(k, {key: v for key, v in body.credentials.items() if str(v).strip()}, vault=True)
    missing = [f.label for f in k.fields if f.required and f.key not in (creds if f.in_vault else settings)]
    if missing:
        raise Problem(400, f"Required: {', '.join(missing)}")
    settings.update(_webhook_host(k, creds))
    now = datetime.now(UTC)
    r = ig.Integration(name=name, template=k.name, shared=k.shared, label=_label(body.label, k.label), enabled=True,
                       settings=settings, secret_fields=[], created_at=now, created_by=p.user.username,
                       updated_at=now, updated_by=p.user.username, test_requested_at=now,
                       test_requested_by=p.user.username)
    db.add(r)
    db.flush()
    if creds:
        _store_secret(db, name, creds, p.user.username)
    hosts = ig.hosts_for(k, ig.settings(db, name))
    _egress(db, request, p, hosts)
    _audit(db, request, p, "integration.add", name, {"template": k.name, "label": r.label, "settings": settings,
                                                     "credential_fields": sorted(creds), "hosts": list(hosts)})
    db.commit()
    return _card(db, name, k, r)


@router.delete("/{name}")
def remove_integration(name: str, request: Request, p: Principal = Depends(require(PERM)),
                       db: Session = Depends(get_db)):
    """Remove an added integration: its stored credentials (all versions) and the indicators it imported.
    Lookup results already shown in incidents stay. Built-in integrations can only be switched off."""
    k, r = _get(db, name, p)
    if not k.addable or r is None:
        raise Problem(409, f"{k.label} is built in; switch it off instead")
    if r.secret_fields:
        try:
            delete_kv(ig.vault_path(db, name))
        except VaultError as e:
            raise Problem(503, f"Could not remove the credentials from OpenBao: {e}") from None
    removed = db.execute(delete(Indicator).where(Indicator.source == name)).rowcount
    removed += db.execute(delete(FeedItem).where(FeedItem.source == name)).rowcount
    db.execute(delete(ig.FeedStatus).where(ig.FeedStatus.source == name))
    db.delete(r)
    _audit(db, request, p, "integration.remove", name, {"template": k.name, "label": r.label,
                                                        "items_removed": removed})
    db.commit()
    return {"removed": name}


@router.put("/{name}/enabled")
def switch(name: str, body: IntegrationSwitchIn, request: Request, p: Principal = Depends(require(PERM)),
           db: Session = Depends(get_db)):
    k, _ = _get(db, name, p)
    if not k.available:
        raise Problem(409, f"{k.label} is not available yet")
    r = ig.row(db, name)
    if r.enabled != body.enabled:
        details: dict = {}
        if body.enabled and k.opt_in:
            # Switching it on sends data to a provider: what was agreed and how it is sent goes into the audit log.
            current = ig.settings(db, name)
            if k.name == "claude_review" and not str(current.get("agreement") or "").strip():
                raise Problem(409, "Save the reference of the client's written agreement first")
            details = {key: current.get(key) for key in ("agreement", "mask", "daily_cap", "effort")
                       if key in current}
            if k.hosts:
                _egress(db, request, p, k.hosts)
                r.test_requested_at, r.test_requested_by = datetime.now(UTC), p.user.username
        r.enabled, r.updated_at, r.updated_by = body.enabled, datetime.now(UTC), p.user.username
        _audit(db, request, p, "integration.enable" if body.enabled else "integration.disable", name, details)
    db.commit()
    return _card(db, name, k, r)


@router.put("/{name}/credentials")
def set_credentials(name: str, body: IntegrationValuesIn, request: Request, p: Principal = Depends(require(PERM)),
                    db: Session = Depends(get_db)):
    """Store credential and account fields in OpenBao (ig.vault_path); blank fields keep their value."""
    k, _ = _get(db, name, p)
    if not k.available or not any(f.in_vault for f in k.fields):
        raise Problem(409, f"{k.label} has no credentials to set here")
    values = _validate(k, {key: v for key, v in body.values.items() if str(v).strip()}, vault=True)
    if not values:
        raise Problem(400, "Nothing to store")
    _store_secret(db, name, values, p.user.username)
    details: dict = {"fields": sorted(values)}                                        # names, never values
    host = _webhook_host(k, values)
    if host:
        r = ig.row(db, name)
        r.settings = {**(r.settings or {}), **host}
        _egress(db, request, p, (host["webhook_host"],))
        details["host"] = host["webhook_host"]
    _audit(db, request, p, "integration.credentials", name, details)
    db.commit()
    return _card(db, name, k, ig.Integration.find(db, name))


@router.put("/{name}/settings")
def set_settings(name: str, body: IntegrationValuesIn, request: Request, p: Principal = Depends(require(PERM)),
                 db: Session = Depends(get_db)):
    k, _ = _get(db, name, p)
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
    if k.name == "active_directory" and "dcs" in changes:
        # The firewall follows this list (cs-firewall-sync on the server): administrator plus a fresh MFA code.
        _fresh_mfa(db, request, p, body.code, name, "integration.ad_dcs_changed")
    if k.name in _FIREWALLED and "address" in changes:
        _fresh_mfa(db, request, p, body.code, name, "integration.address_changed")
    if k.name == "sentinelone" and "response_isolation" in changes:
        # Lets Cyber Sentinel change something on a protected system: administrator plus a fresh MFA code.
        _fresh_mfa(db, request, p, body.code, name, "integration.response_isolation_changed",
                   "switch isolation by Cyber Sentinel on or off")
    if changes:
        r.settings = {**(r.settings or {}), **values}
        r.updated_at, r.updated_by = datetime.now(UTC), p.user.username
        if k.addable or k.name in ig.OWN_EGRESS:
            _egress(db, request, p, ig.hosts_for(k, ig.settings(db, name)))
            r.test_requested_at, r.test_requested_by = r.updated_at, p.user.username
        _audit(db, request, p, "integration.settings", name, changes)
        if k.name == "active_directory" and "dcs" in changes:
            _audit(db, request, p, "integration.ad_dcs_changed", name,
                   {"from": changes["dcs"][0], "to": changes["dcs"][1], "mfa": True, "ports": [389, 636]})
        if k.name in _FIREWALLED and "address" in changes:
            _audit(db, request, p, "integration.address_changed", name,
                   {"from": changes["address"][0], "to": changes["address"][1], "mfa": True, "protocol": "tcp"})
        if k.name == "sentinelone" and "response_isolation" in changes:
            _audit(db, request, p, "integration.response_isolation_changed", name,
                   {"from": changes["response_isolation"][0], "to": changes["response_isolation"][1], "mfa": True})
        if k.name == "active_directory" and "protocol" in changes and changes["protocol"][1] == "ldap":
            _audit(db, request, p, "integration.unencrypted_connection", name,
                   {"protocol": "ldap", "note": "plain LDAP chosen: directory data is not encrypted"})
    db.commit()
    return _card(db, name, k, r)


@router.post("/{name}/test", status_code=202)
def test(name: str, request: Request, p: Principal = Depends(require(PERM)), db: Session = Depends(get_db)):
    k, _ = _get(db, name, p)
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
    """Pin the certificates the last connection test saw (Wazuh, domain controllers). The administrator compares
    them first."""
    k, r = _get(db, name, p)
    presented = ((r.test_result or {}).get("presented") or {}) if r else {}
    if not presented:
        raise Problem(409, "Run a connection test first: it shows the certificates to trust")
    try:
        write_kv(ig.vault_path(db, name), presented)
    except VaultError as e:
        raise Problem(503, f"Could not store the certificates in OpenBao: {e}") from None
    now = datetime.now(UTC)
    r.secret_fields = sorted(set(r.secret_fields or []) | set(presented))
    r.secret_updated_at, r.secret_updated_by = now, p.user.username
    r.test_requested_at, r.test_requested_by = now, p.user.username
    _audit(db, request, p, "integration.trust_certificates", name, presented)   # fingerprints are not secret
    db.commit()
    return _card(db, name, k, r)
