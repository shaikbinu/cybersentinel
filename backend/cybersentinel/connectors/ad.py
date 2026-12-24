"""Active Directory assessment collector (container cs-ad, module 7). Strictly read-only.

Connects to a domain controller over LDAPS (636) or LDAP with StartTLS (389), checks that the certificate matches
the one an administrator trusted on the Integrations page (pinning), binds with the
read-only service account from OpenBao (kv/connectors/active_directory) and reads what the checks in ad_checks need:
users, computers, privileged group membership, the default password policy, trusts and a few domain settings.
A proof-of-concept mode, plain LDAP on 389 (chosen explicitly on the page, audited, shown as "not encrypted"), is
for domain controllers without a certificate: the account signs in with NTLM, so the password is never sent, but
the directory data crosses the LAN unencrypted. A simple bind without TLS is never made.
The connection is opened with ldap3's read_only flag, so add, modify, delete and rename are refused in the client
before anything is sent. Never read: password hashes, descriptions, LAPS passwords, BitLocker keys.

If a domain controller is unreachable the next one in the list is tried (failover). The firewall (step 14) lets this
container reach only the domain controllers set on the Integrations page, on TCP 389 and 636: the root host helper
cs-firewall-sync re-validates that list every minute (private IPv4 only, at most 4) and updates the nftables set.

Run:  python -m cybersentinel.connectors.ad            (loop: tests, scheduled and requested assessments)
      python -m cybersentinel.connectors.ad --once     (one assessment now, for checks)
      python -m cybersentinel.connectors.ad --health   (exit 0 while the loop is alive)
"""

import hashlib
import ipaddress
import json
import logging
import os
import ssl
import struct
import sys
import time
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import delete, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session

from .. import ad_checks
from ..models import AdAssessment, AdFinding, ConnectorStatus
from ..vault import VaultError, read_kv

log = logging.getLogger("cybersentinel.connectors.ad")
NAME = "active_directory"
PAGE = 500
MAX_OBJECTS = 200_000          # per object class, a guard against runaway searches
KEEP_ASSESSMENTS = 60
HEARTBEAT = "/tmp/cs-ad-heartbeat"   # noqa: S108  (the container's private tmpfs)

USER_ATTRS = ["sAMAccountName", "distinguishedName", "userAccountControl", "pwdLastSet", "lastLogonTimestamp",
              "adminCount", "servicePrincipalName", "objectSid", "sIDHistory", "whenCreated",
              "msDS-AllowedToDelegateTo"]
COMPUTER_ATTRS = ["sAMAccountName", "dNSHostName", "distinguishedName", "userAccountControl", "operatingSystem",
                  "lastLogonTimestamp", "primaryGroupID", "msDS-AllowedToDelegateTo",
                  "msDS-AllowedToActOnBehalfOfOtherIdentity", "ms-Mcs-AdmPwdExpirationTime",
                  "msLAPS-PasswordExpirationTime"]
DOMAIN_ATTRS = ["minPwdLength", "lockoutThreshold", "pwdProperties", "pwdHistoryLength", "ms-DS-MachineAccountQuota",
                "msDS-Behavior-Version", "objectSid"]
FORBIDDEN = {"unicodepwd", "dbcspwd", "ntpwdhistory", "lmpwdhistory", "supplementalcredentials", "description",
             "ms-mcs-admpwd", "mslaps-password", "mslaps-encryptedpassword", "msfve-recoverypassword"}
IN_CHAIN = "1.2.840.113556.1.4.1941"   # LDAP_MATCHING_RULE_IN_CHAIN: nested group membership


class PinError(RuntimeError):
    pass


class ADError(RuntimeError):
    pass


# -- Attribute decoding ------------------------------------------------------------------------------------------

def _first(raw: dict, key: str) -> bytes | None:
    for k, v in raw.items():
        if k.lower() == key.lower() and v:
            return v[0]
    return None


def _all(raw: dict, key: str) -> list[bytes]:
    for k, v in raw.items():
        if k.lower() == key.lower():
            return list(v or [])
    return []


def _str(raw: dict, key: str) -> str | None:
    v = _first(raw, key)
    return v.decode("utf-8", "replace") if v is not None else None


def _int(raw: dict, key: str) -> int | None:
    v = _first(raw, key)
    try:
        return int(v) if v is not None else None
    except ValueError:
        return None


def filetime(value: int | None) -> datetime | None:
    """Windows FILETIME (100 ns since 1601) to UTC; 0 and 'never' are None."""
    if not value or value >= 0x7FFFFFFFFFFFFFFF or value < 0:
        return None
    return datetime(1601, 1, 1, tzinfo=UTC) + timedelta(microseconds=value // 10)


def gentime(value: str | None) -> datetime | None:
    """LDAP GeneralizedTime (20240131120000.0Z) to UTC."""
    if not value:
        return None
    try:
        return datetime.strptime(value[:14], "%Y%m%d%H%M%S").replace(tzinfo=UTC)
    except ValueError:
        return None


def sid_str(b: bytes | None) -> str | None:
    """Binary objectSid to S-1-5-21-... form."""
    if not b or len(b) < 8:
        return None
    rev, count = b[0], b[1]
    if len(b) < 8 + 4 * count:
        return None
    auth = int.from_bytes(b[2:8], "big")
    subs = struct.unpack("<" + "I" * count, b[8:8 + 4 * count])
    return f"S-{rev}-{auth}" + "".join(f"-{s}" for s in subs)


def _rid(sid: str | None) -> int | None:
    try:
        return int(sid.rsplit("-", 1)[1]) if sid else None
    except (ValueError, IndexError):
        return None


def normalise_user(raw: dict) -> dict:
    sid = sid_str(_first(raw, "objectSid"))
    return {
        "name": _str(raw, "sAMAccountName") or "?", "dn": _str(raw, "distinguishedName") or "",
        "uac": _int(raw, "userAccountControl") or 0, "pwd_last_set": filetime(_int(raw, "pwdLastSet")),
        "last_logon": filetime(_int(raw, "lastLogonTimestamp")), "admin_count": _int(raw, "adminCount") or 0,
        "spns": [s.decode("utf-8", "replace") for s in _all(raw, "servicePrincipalName")][:20],
        "rid": _rid(sid), "sid_history": bool(_all(raw, "sIDHistory")),
        "created": gentime(_str(raw, "whenCreated")),
        "delegate_to": [s.decode("utf-8", "replace") for s in _all(raw, "msDS-AllowedToDelegateTo")][:20],
    }


def normalise_computer(raw: dict) -> dict:
    name = _str(raw, "dNSHostName") or (_str(raw, "sAMAccountName") or "?").rstrip("$")
    return {
        "name": name, "dn": _str(raw, "distinguishedName") or "", "uac": _int(raw, "userAccountControl") or 0,
        "os": _str(raw, "operatingSystem") or "", "last_logon": filetime(_int(raw, "lastLogonTimestamp")),
        "primary_group": _int(raw, "primaryGroupID"),
        "delegate_to": [s.decode("utf-8", "replace") for s in _all(raw, "msDS-AllowedToDelegateTo")][:20],
        "rbcd": bool(_all(raw, "msDS-AllowedToActOnBehalfOfOtherIdentity")),
        "laps": bool(_all(raw, "ms-Mcs-AdmPwdExpirationTime") or _all(raw, "msLAPS-PasswordExpirationTime")),
    }


def dn_of_domain(domain: str) -> str:
    return ",".join(f"DC={p}" for p in domain.strip(".").split("."))


# -- Connection --------------------------------------------------------------------------------------------------

def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def pin_key(dc: str) -> str:
    return "cert_" + dc.replace(".", "_").replace(":", "_")


def parse_dcs(value: str) -> list[str]:
    """Comma- or space-separated IP addresses, in failover order."""
    out: list[str] = []
    for part in str(value or "").replace(";", ",").replace(" ", ",").split(","):
        if part.strip():
            out.append(str(ipaddress.ip_address(part.strip())))
    return list(dict.fromkeys(out))


def _peer_cert(conn) -> bytes:
    sock = conn.socket
    der = sock.getpeercert(binary_form=True) if hasattr(sock, "getpeercert") else None
    if der is None and hasattr(sock, "do_handshake"):
        sock.do_handshake()
        der = sock.getpeercert(binary_form=True)
    if not der:
        raise PinError("the domain controller presented no certificate")
    return der


def _md4(data: bytes) -> bytes:
    """MD4 (RFC 1320), for the NT hash only: OpenSSL 3 no longer provides it to hashlib."""
    def f(x, y, z): return (x & y) | (~x & z)
    def g(x, y, z): return (x & y) | (x & z) | (y & z)
    def h(x, y, z): return x ^ y ^ z
    def rol(v, n): return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF
    msg = data + b"\x80" + b"\x00" * ((55 - len(data)) % 64) + struct.pack("<Q", len(data) * 8)
    a, b, c, d = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    for i in range(0, len(msg), 64):
        x = struct.unpack("<16I", msg[i:i + 64])
        aa, bb, cc, dd = a, b, c, d
        for k in range(16):
            j, s = k, (3, 7, 11, 19)[k % 4]
            a, b, c, d = d, rol((a + f(b, c, d) + x[j]) & 0xFFFFFFFF, s), b, c
        for k in range(16):
            j, s = (k % 4) * 4 + k // 4, (3, 5, 9, 13)[k % 4]
            a, b, c, d = d, rol((a + g(b, c, d) + x[j] + 0x5A827999) & 0xFFFFFFFF, s), b, c
        for k in range(16):
            j, s = (0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15)[k], (3, 9, 11, 15)[k % 4]
            a, b, c, d = d, rol((a + h(b, c, d) + x[j] + 0x6ED9EBA1) & 0xFFFFFFFF, s), b, c
        a, b, c, d = (a + aa) & 0xFFFFFFFF, (b + bb) & 0xFFFFFFFF, (c + cc) & 0xFFFFFFFF, (d + dd) & 0xFFFFFFFF
    return struct.pack("<4I", a, b, c, d)


def ntlm_credentials(user: str, password: str) -> tuple[str, str]:
    """DOMAIN\\user and the password as LM:NT hash for ldap3's NTLM bind (the password itself is never sent)."""
    if "\\" not in user and "@" in user:
        name, domain = user.split("@", 1)
        user = f"{domain}\\{name}"
    return user, "aad3b435b51404eeaad3b435b51404ee:" + _md4(password.encode("utf-16-le")).hex()


def _open(dc: str, protocol: str, timeout: float):
    """A not yet bound connection to one DC and the fingerprint of the certificate it presented (None for plain
    LDAP, the proof-of-concept mode without encryption)."""
    import ldap3
    plain = protocol == "ldap"
    tls = ldap3.Tls(validate=ssl.CERT_NONE)   # trust comes from the pinned fingerprint, checked before the bind
    ldaps = protocol == "ldaps"
    server = ldap3.Server(dc, port=636 if ldaps else 389, use_ssl=ldaps, tls=None if plain else tls,
                          get_info=ldap3.NONE, connect_timeout=timeout)
    conn = ldap3.Connection(server, authentication=ldap3.NTLM if plain else ldap3.SIMPLE, read_only=True,
                            auto_bind=False, auto_referrals=False, receive_timeout=max(30, int(timeout) * 3),
                            raise_exceptions=False)
    conn.open(read_server_info=False)
    if plain:
        return conn, None
    if not ldaps and not conn.start_tls(read_server_info=False):
        conn.unbind()
        raise ADError(f"{dc}: StartTLS refused ({conn.result.get('description')})")
    return conn, fingerprint(_peer_cert(conn))


SIGNING_HINT = ("the domain controller requires LDAP signing or an encrypted connection, so plain LDAP cannot be "
                "used: switch the connection to ldaps or starttls (needs a certificate on the DC)")


def connect(dcs: list[str], protocol: str, creds: dict, timeout: float = 10) -> tuple[Any, str]:
    """Bind to the first DC that answers, has the trusted certificate and accepts the account. In plain LDAP mode
    there is no certificate; the account signs in with NTLM, so its password is not sent, but the directory data
    is not encrypted."""
    errors = []
    for dc in dcs:
        try:
            conn, fp = _open(dc, protocol, timeout)
        except (OSError, ADError, PinError) as e:
            errors.append(f"{dc}: {e}")
            continue
        except Exception as e:  # noqa: BLE001  (ldap3 socket errors)
            errors.append(f"{dc}: {type(e).__name__}: {e}")
            continue
        if protocol != "ldap":
            pin = (creds.get(pin_key(dc)) or "").replace(":", "").lower()
            if fp != pin:
                conn.unbind()
                errors.append(f"{dc}: certificate does not match the trusted one (run Test connection on the "
                              "Integrations page and trust the certificate shown)")
                continue
            conn.user, conn.password = creds["bind_user"], creds["bind_password"]
        else:
            conn.user, conn.password = ntlm_credentials(creds["bind_user"], creds["bind_password"])
        if not conn.bind():
            result = conn.result or {}
            desc = result.get("description") or conn.last_error or "refused"
            conn.unbind()
            if result.get("result") == 8 or "strongerAuthRequired" in str(desc):
                errors.append(f"{dc}: {SIGNING_HINT}")
            else:
                errors.append(f"{dc}: sign-in refused ({desc})")
            continue
        return conn, dc
    raise ADError("; ".join(errors) or "no domain controller configured")


def _search(conn, base: str, flt: str, attrs: list[str], scope: str = "SUBTREE", controls=None) -> Iterator[dict]:
    import ldap3
    bad = [a for a in attrs if a.lower() in FORBIDDEN]
    if bad:
        raise ADError(f"refusing to read {', '.join(bad)}")
    n = 0
    sc = {"SUBTREE": ldap3.SUBTREE, "BASE": ldap3.BASE, "LEVEL": ldap3.LEVEL}[scope]
    extra = {"controls": controls} if controls else {}
    for e in conn.extend.standard.paged_search(base, flt, search_scope=sc, attributes=attrs, paged_size=PAGE,
                                               generator=True, **extra):
        if e.get("type") != "searchResEntry":
            continue
        n += 1
        if n > MAX_OBJECTS:
            raise ADError(f"more than {MAX_OBJECTS} objects for {flt}")
        yield {"dn": e.get("dn", ""), "raw": e.get("raw_attributes") or {}}
    if conn.result and conn.result.get("result") not in (0, None):
        raise ADError(f"search {flt} failed: {conn.result.get('description')}")


def collect(conn, domain: str) -> dict:
    """Everything the checks need, read-only, as plain data."""
    root = next(_search(conn, "", "(objectClass=*)", ["defaultNamingContext", "configurationNamingContext",
                                                       "dnsHostName"], scope="BASE"), None)
    base = (_str(root["raw"], "defaultNamingContext") if root else None) or dn_of_domain(domain)
    if domain and base.lower() != dn_of_domain(domain).lower():
        raise ADError(f"the domain controller serves {base}, not {dn_of_domain(domain)}: check the domain name")
    config = (_str(root["raw"], "configurationNamingContext") if root else None) or f"CN=Configuration,{base}"
    d = next(_search(conn, base, "(objectClass=domainDNS)", DOMAIN_ATTRS, scope="BASE"), None)
    if d is None:
        raise ADError("the domain object could not be read: check the account's permissions")
    draw = d["raw"]
    domain_sid = sid_str(_first(draw, "objectSid")) or ""
    data: dict = {"domain": {"min_pwd_length": _int(draw, "minPwdLength"),
                             "lockout_threshold": _int(draw, "lockoutThreshold"),
                             "pwd_properties": _int(draw, "pwdProperties"),
                             "pwd_history": _int(draw, "pwdHistoryLength"),
                             "machine_quota": _int(draw, "ms-DS-MachineAccountQuota"),
                             "level": _int(draw, "msDS-Behavior-Version")}}
    data["users"] = [normalise_user(e["raw"]) for e in
                     _search(conn, base, "(&(objectCategory=person)(objectClass=user))", USER_ATTRS)]
    data["computers"] = [normalise_computer(e["raw"]) for e in
                         _search(conn, base, "(objectCategory=computer)", COMPUTER_ATTRS)]
    data["privileged"] = {}
    for label, ref in ad_checks.PRIVILEGED.items():
        sid = ref if ref.startswith("S-") else domain_sid + ref
        g = next(_search(conn, base, f"(objectSid={sid})", ["distinguishedName"]), None)
        if g is None:
            continue   # Enterprise and Schema Admins exist only in the forest root domain
        data["privileged"][label] = members(conn, base, g["dn"])
    pu = next(_search(conn, base, f"(objectSid={domain_sid}-525)", ["distinguishedName"]), None)
    data["protected_users"] = members(conn, base, pu["dn"]) if pu else []
    data["trusts"] = []
    for t in _search(conn, f"CN=System,{base}", "(objectClass=trustedDomain)",
                     ["trustPartner", "trustDirection", "trustAttributes", "trustType"]):
        attrs = _int(t["raw"], "trustAttributes") or 0
        data["trusts"].append({"name": _str(t["raw"], "trustPartner") or t["dn"],
                               "direction": _int(t["raw"], "trustDirection") or 0, "attributes": attrs,
                               "type": "forest-internal" if attrs & 0x20 else "external"})
    try:
        rb = next(_search(conn, f"CN=Recycle Bin Feature,CN=Optional Features,CN=Directory Service,CN=Windows NT,"
                                f"CN=Services,{config}", "(objectClass=*)", ["msDS-EnabledFeatureBL"], scope="BASE"),
                  None)
        data["recycle_bin"] = bool(rb and _all(rb["raw"], "msDS-EnabledFeatureBL"))
    except ADError:
        data["recycle_bin"] = None   # not readable: no finding
    data["base_dn"], data["config_dn"], data["domain_sid"] = base, config, domain_sid
    return data


def _sd_control():
    from ldap3.protocol.microsoft import security_descriptor_control
    return security_descriptor_control(sdflags=0x05)   # owner and DACL only: readable by any signed-in user


def _with_sd(conn, base: str, flt: str = "(objectClass=*)", attrs: list[str] | None = None,
             scope: str = "BASE") -> list[dict]:
    from .. import ad_deep
    try:
        rows = list(_search(conn, base, flt, ["nTSecurityDescriptor", *(attrs or [])], scope=scope,
                            controls=_sd_control()))
    except ADError:
        return []
    for r in rows:
        r["sd"] = ad_deep.parse_sd(_first(r["raw"], "nTSecurityDescriptor"))
    return rows


def collect_deep(conn, data: dict) -> dict:
    """What the deep assessment needs, read-only: owner and permissions of the objects that control the domain,
    Certificate Services templates and objects, and a few exposure settings. Never reads secrets."""
    base, config, dsid = data["base_dn"], data["config_dn"], data["domain_sid"]
    objects: list[dict] = []

    def add(rows: list[dict], kind: str, label: str | None = None) -> None:
        for r in rows:
            objects.append({"kind": kind, "dn": r["dn"], "label": label or r["dn"].split(",")[0][3:], "sd": r["sd"]})

    dom_rows = _with_sd(conn, base, attrs=["gPLink"])
    add(dom_rows, "domain", "the domain")
    add(_with_sd(conn, f"CN=AdminSDHolder,CN=System,{base}"), "adminsdholder", "AdminSDHolder")
    dc_ou = _with_sd(conn, f"OU=Domain Controllers,{base}", attrs=["gPLink"])
    add(dc_ou, "ou", "the Domain Controllers OU")
    for label, ref in ad_checks.PRIVILEGED.items():
        sid = ref if ref.startswith("S-") else dsid + ref
        add(_with_sd(conn, base, f"(objectSid={sid})", scope="SUBTREE"), "group", label)
    links = []   # group policies linked to the domain or to the Domain Controllers OU
    for r in [*dom_rows, *dc_ou]:
        for part in (_str(r["raw"], "gPLink") or "").split("]"):
            if "LDAP://" in part:
                links.append(part.split("LDAP://", 1)[1].split(";")[0])
    for dn in dict.fromkeys(links):
        rows = _with_sd(conn, dn, attrs=["displayName"])
        for r in rows:
            objects.append({"kind": "gpo", "dn": r["dn"], "label": f"GPO {_str(r['raw'], 'displayName') or r['dn']}",
                            "sd": r["sd"]})
    pks = f"CN=Public Key Services,CN=Services,{config}"
    published: set[str] = set()
    pki_objects: list[dict] = []
    for r in _with_sd(conn, f"CN=Enrollment Services,{pks}", "(objectClass=pKIEnrollmentService)",
                      ["certificateTemplates", "dNSHostName", "cn"], scope="LEVEL"):
        published |= {v.decode("utf-8", "replace").lower() for v in _all(r["raw"], "certificateTemplates")}
        pki_objects.append({"label": f"CA {_str(r['raw'], 'cn')}", "dn": r["dn"], "sd": r["sd"]})
    for dn, label in ((pks, "Public Key Services"), (f"CN=Certificate Templates,{pks}", "the template container"),
                      (f"CN=NTAuthCertificates,{pks}", "NTAuthCertificates")):
        pki_objects += [{"label": label, "dn": r["dn"], "sd": r["sd"]} for r in _with_sd(conn, dn)]
    templates = []
    for r in _with_sd(conn, f"CN=Certificate Templates,{pks}", "(objectClass=pKICertificateTemplate)",
                      ["cn", "displayName", "msPKI-Certificate-Name-Flag", "msPKI-Enrollment-Flag",
                       "msPKI-RA-Signature", "pKIExtendedKeyUsage", "msPKI-Certificate-Application-Policy"],
                      scope="LEVEL"):
        raw = r["raw"]
        name = _str(raw, "cn") or r["dn"]
        ekus = {v.decode() for v in _all(raw, "pKIExtendedKeyUsage")} | {
            v.decode() for v in _all(raw, "msPKI-Certificate-Application-Policy")}
        templates.append({"name": name, "display": _str(raw, "displayName"), "published": name.lower() in published,
                          "name_flag": (_int(raw, "msPKI-Certificate-Name-Flag") or 0) & 0xFFFFFFFF,
                          "enroll_flag": (_int(raw, "msPKI-Enrollment-Flag") or 0) & 0xFFFFFFFF,
                          "ra_sigs": _int(raw, "msPKI-RA-Signature") or 0, "ekus": sorted(ekus), "sd": r["sd"]})
    extra: dict = {}
    ds = next(_search(conn, f"CN=Directory Service,CN=Windows NT,CN=Services,{config}", "(objectClass=*)",
                      ["dSHeuristics"], scope="BASE"), None)
    extra["dsheuristics"] = _str(ds["raw"], "dSHeuristics") if ds else None
    pw2k = next(_search(conn, base, "(objectSid=S-1-5-32-554)", ["member"]), None)
    extra["prewin2000"] = [m.decode("utf-8", "replace") for m in _all(pw2k["raw"], "member")] if pw2k else []
    dns = next(_search(conn, base, "(&(objectClass=group)(sAMAccountName=DnsAdmins))", ["distinguishedName"]), None)
    extra["dnsadmins"] = members(conn, base, dns["dn"]) if dns else []
    # presence only: the filter matches accounts where the attribute is set; its value is never requested
    extra["userpassword"] = [(_str(e["raw"], "sAMAccountName") or e["dn"], e["dn"]) for e in _search(
        conn, base, "(&(objectCategory=person)(|(userPassword=*)(unixUserPassword=*)))", ["sAMAccountName"])]
    for g in ("Schema Admins", "Enterprise Admins"):
        extra[g] = list((data.get("privileged") or {}).get(g, []))
    extra["spns"] = [(u["name"], u.get("spns") or []) for u in data.get("users", []) if u.get("spns")]
    # names for every SID that holds a right or owns a key object
    sids = {a.sid for o in [*objects, *pki_objects, *templates] for a in o["sd"]["aces"]}
    sids |= {o["sd"]["owner"] for o in [*objects, *pki_objects] if o["sd"].get("owner")}
    names: dict[str, str] = {}
    for sid in sorted(s for s in sids if s.startswith("S-1-5-21-"))[:500]:
        e = next(_search(conn, base, f"(objectSid={sid})", ["sAMAccountName"]), None)
        if e is not None:
            names[sid] = _str(e["raw"], "sAMAccountName") or e["dn"]
    return {"domain_sid": dsid, "names": names, "objects": objects, "templates": templates,
            "pki_objects": pki_objects, "extra": extra}


def members(conn, base: str, group_dn: str) -> list[str]:
    """Distinguished names of users who are members of the group, directly or through nested groups."""
    esc = group_dn.replace("\\", "\\5c").replace("(", "\\28").replace(")", "\\29").replace("*", "\\2a")
    return [e["dn"] for e in _search(conn, base, f"(&(objectCategory=person)(memberOf:{IN_CHAIN}:={esc}))",
                                     ["distinguishedName"])]


# -- Settings, credentials, status -------------------------------------------------------------------------------

def _config(db: Session) -> dict:
    from .. import integrations
    s = integrations.settings(db, NAME)
    return {"dcs": parse_dcs(s.get("dcs") or ""), "domain": str(s.get("domain") or "").strip().lower(),
            "protocol": s.get("protocol") or "ldaps", "interval_hours": int(s.get("interval_hours") or 24),
            "stale_days": int(s.get("stale_days") or 90)}


def _vault_path() -> str:
    """Where the service account of the customer this pass works for lives in OpenBao."""
    from .. import integrations
    from ..db import _sessionmaker
    with _sessionmaker()() as db:
        return integrations.vault_path(db, NAME)


def _creds() -> dict:
    c = read_kv(_vault_path())
    missing = [k for k in ("bind_user", "bind_password") if not c.get(k)]
    if missing:
        raise VaultError("the service account is not set yet (Integrations, Active Directory, Edit)")
    return c


MAX_DCS = 4          # per customer
MAX_DCS_ALL = 16     # all customers together: what the firewall set may hold (cs-firewall-sync checks it again)
_PRIVATE = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]


def dc_allowed(ip: str) -> bool:
    """Only private (RFC 1918) IPv4 addresses can be domain controllers: never the internet, loopback or this
    server's container networks (172.31.0.0/16)."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return (a.version == 4 and any(a in n for n in _PRIVATE) and a not in ipaddress.ip_network("172.31.0.0/16"))


def wanted_dcs(db: Session) -> list[str]:
    """DC addresses set on the Integrations page, validated: what the host helper should allow in the firewall."""
    from .. import integrations
    try:
        dcs = parse_dcs(integrations.settings(db, NAME).get("dcs") or "")
    except ValueError:
        return []
    return [d for d in dcs if dc_allowed(d)][:MAX_DCS]


def allowed_dcs(db: Session | None = None) -> list[str]:
    """DC addresses the firewall currently lets this collector reach, as reported by the root host helper
    (cs-firewall-sync) after it applied them."""
    from .. import integrations
    from ..db import _sessionmaker
    own = db is None
    db = db or _sessionmaker()()
    try:
        r = integrations.Integration.find(db, NAME)
        return list(((r.settings or {}) if r else {}).get("firewall_dcs") or [])
    finally:
        if own:
            db.close()


def record_applied(db: Session, dcs: list[str]) -> bool:
    """The host helper applied these addresses to the firewall. Returns True when the stored list changed."""
    from .. import integrations
    dcs = [d for d in dcs if dc_allowed(d)][:MAX_DCS]
    r = integrations.row(db, NAME)
    st = dict(r.settings or {})
    if st.get("firewall_dcs") == dcs:
        return False
    st["firewall_dcs"], st["firewall_at"] = dcs, datetime.now(UTC).isoformat()
    r.settings = st
    from .. import audit
    audit.record(db, "firewall.ad_dcs_applied", actor="cs-firewall-sync", object_type="integration", object_id=NAME,
                 details={"dcs": dcs, "ports": [389, 636]})
    db.commit()
    return True


def set_status(db: Session, *, error: str | None = None, detail: dict | None = None) -> None:
    now = datetime.now(UTC)
    values: dict[str, Any] = {"name": NAME, "last_attempt": now}
    if error is None:
        values.update(last_success=now, last_error=None, detail=detail or {})
    else:
        values["last_error"] = error[:500]
    stmt = insert(ConnectorStatus).values(**values)
    db.execute(stmt.on_conflict_do_update(index_elements=["name", "customer_id"],
                                          set_={k: v for k, v in values.items() if k != "name"}))
    db.commit()


def connection_test(cfg: dict) -> tuple[bool, str, dict]:
    """Reach each DC, show its certificate, and try the account on the first trusted one. Nothing is stored."""
    if not cfg["dcs"]:
        return False, "Enter the domain controller addresses first", {}
    blocked = [dc for dc in cfg["dcs"] if dc not in allowed_dcs()]
    if blocked:
        return False, (f"The firewall is being updated for {', '.join(blocked)} (within a minute of saving). "
                       "Test again shortly; if this stays, check that cs-firewall-sync runs on the server"), {}
    presented, reach = {}, []
    for dc in cfg["dcs"]:
        try:
            conn, fp = _open(dc, cfg["protocol"], 8)
            conn.unbind()
            if fp is not None:
                presented[pin_key(dc)] = fp
            reach.append(dc)
        except Exception as e:  # noqa: BLE001
            reach.append(f"{dc} not reachable ({type(e).__name__}: {str(e)[:120]})")
    if not [r for r in reach if " " not in r]:
        return False, "No domain controller answered: " + "; ".join(reach), {}
    try:
        c = read_kv(_vault_path())
    except VaultError as e:
        return False, str(e), {"presented": presented}
    mismatch = [k for k, fp in presented.items() if (c.get(k) or "").replace(":", "").lower() != fp]
    extra = {"presented": presented, "pinned_match": not mismatch} if presented else {}
    if mismatch:
        return False, ("Compare the certificate fingerprints shown with the domain controllers, then trust them. "
                       "Nothing is sent to a domain controller until its certificate is trusted."), extra
    if not c.get("bind_user") or not c.get("bind_password"):
        return False, ("Certificates trusted. Now enter the service account and save" if presented else
                       "Enter the service account and save"), extra
    try:
        conn, dc = connect(cfg["dcs"], cfg["protocol"], c, timeout=8)
    except ADError as e:
        return False, str(e)[:480], extra
    try:
        root = next(_search(conn, "", "(objectClass=*)", ["defaultNamingContext"], scope="BASE"), None)
        base = _str(root["raw"], "defaultNamingContext") if root else ""
        if cfg["domain"] and (base or "").lower() != dn_of_domain(cfg["domain"]).lower():
            return False, f"Signed in, but {dc} serves {base}, not {cfg['domain']}", extra
        who = conn.extend.standard.who_am_i() or c["bind_user"]
    finally:
        conn.unbind()
    down = [r for r in reach if " " in r]
    tail = f" ({'; '.join(down)})" if down else ""
    up = len([r for r in reach if " " not in r])
    mode = " NOT ENCRYPTED (plain LDAP, proof of concept only)." if cfg["protocol"] == "ldap" else ""
    return True, (f"Signed in to {dc} as {who}, read-only.{mode} {up} of {len(cfg['dcs'])} domain "
                  f"controllers reachable{tail}"), extra


# -- Assessment --------------------------------------------------------------------------------------------------

def save_computers(db: Session, computers: list[dict]) -> None:
    """Replace the computer inventory with this assessment's (Endpoint Security matches it against agents)."""
    from ..models import AdComputer
    now = datetime.now(UTC)
    db.execute(delete(AdComputer))
    seen = set()
    for c in computers:
        dn = (c.get("dn") or "")[:512]
        if not dn or dn in seen:
            continue
        seen.add(dn)
        dns = (c.get("name") or "")[:256]
        db.add(AdComputer(dn=dn, name=dns.split(".")[0].lower()[:128], dns=dns or None, os=(c.get("os") or "")[:128]
                          or None, enabled=ad_checks._enabled(c), last_logon=c.get("last_logon"), updated_at=now,
                          is_dc=c.get("primary_group") == 516 or bool(c.get("uac", 0) & 0x2000)))


def run_assessment(db: Session, a: AdAssessment, cfg: dict, creds: dict) -> AdAssessment:
    a.status, a.started_at, a.error = "running", datetime.now(UTC), None
    db.commit()
    try:
        conn, dc = connect(cfg["dcs"], cfg["protocol"], creds)
        try:
            data = collect(conn, cfg["domain"])
            deep = collect_deep(conn, data) if a.kind == "deep" else None
        finally:
            conn.unbind()
        findings = ad_checks.run(data, stale_days=cfg["stale_days"])
        from .. import ad_deep
        deep_findings = ad_deep.run(deep) if deep is not None else []
    except Exception as e:
        db.rollback()
        a.status, a.finished_at, a.error = "failed", datetime.now(UTC), f"{type(e).__name__}: {e}"[:500]
        db.commit()
        set_status(db, error=a.error)
        raise
    db.execute(delete(AdFinding).where(AdFinding.assessment_id == a.id))
    for f in [*findings, *deep_findings]:
        db.add(AdFinding(assessment_id=a.id, check_id=f.check_id, category=f.category, severity=f.severity,
                         title=f.title[:300], count=f.count, summary=f.summary[:1000],
                         recommendation=f.recommendation[:1000], objects=f.objects))
    save_computers(db, data["computers"])
    sev = {s: sum(1 for f in findings if f.severity == s) for s in ("critical", "high", "medium", "low")}
    users = data["users"]
    a.counts = {"users": len(users), "enabled_users": sum(1 for u in users if ad_checks._enabled(u)),
                "computers": len(data["computers"]), "privileged": len({dn for v in data["privileged"].values()
                                                                        for dn in v}), **sev}
    if a.kind == "deep":
        a.counts["deep"] = {s: sum(1 for f in deep_findings if f.severity == s)
                            for s in ("critical", "high", "medium", "low")}
    a.status, a.finished_at, a.dc, a.domain = "done", datetime.now(UTC), dc, cfg["domain"] or data["base_dn"]
    a.score = ad_checks.score(findings)
    db.commit()
    set_status(db, detail={"assessment": a.id, "score": a.score, "dc": dc, **sev})
    old = db.execute(select(AdAssessment.id).order_by(AdAssessment.id.desc()).offset(KEEP_ASSESSMENTS)).scalars().all()
    if old:
        db.execute(delete(AdAssessment).where(AdAssessment.id.in_(old)))
        db.commit()
    return a


def _fixed_since(db: Session, when: datetime) -> bool:
    from .. import integrations
    r = integrations.Integration.find(db, NAME)
    if r is None:
        return False
    changed = [t for t in (r.updated_at, r.secret_updated_at) if t is not None]
    test = r.test_result or {}
    if test.get("ok") and test.get("at"):
        try:
            changed.append(datetime.fromisoformat(test["at"]))
        except ValueError:
            pass
    return any(t > when for t in changed)


def next_assessment(db: Session, cfg: dict) -> AdAssessment | None:
    """A requested run, or a scheduled one when the last finished more than interval_hours ago."""
    a = db.execute(select(AdAssessment).where(AdAssessment.status == "requested")
                   .order_by(AdAssessment.requested_at).limit(1)).scalar_one_or_none()
    if a is not None:
        return a
    last = db.execute(select(AdAssessment).where(AdAssessment.status.in_(("done", "failed")))
                      .order_by(AdAssessment.requested_at.desc()).limit(1)).scalar_one_or_none()
    due = last is None or (last.finished_at or last.requested_at) < datetime.now(UTC) - timedelta(
        hours=cfg["interval_hours"])
    if last is not None and last.status == "failed":
        failed_at = last.finished_at or last.requested_at
        # retry hourly, or at once when something was fixed since: settings, credentials, trusted certificates or a
        # connection test that passed
        due = failed_at < datetime.now(UTC) - timedelta(hours=1) or _fixed_since(db, failed_at)
    if not due:
        return None
    a = AdAssessment(status="requested", trigger="schedule", requested_by="system", requested_at=datetime.now(UTC))
    db.add(a)
    db.commit()
    return a


def _control(state: dict) -> tuple[bool, dict]:
    from .. import integrations
    from ..db import _sessionmaker
    with _sessionmaker()() as db:
        cfg = _config(db)
        r = integrations.take_test(db, NAME)
        if r is not None:
            ok, msg, extra = connection_test(cfg)
            integrations.report_test(db, r, ok, msg, **extra)
            log.info("ad: connection test %s: %s", "passed" if ok else "failed", msg)
        row = integrations.Integration.find(db, NAME)
        version = row.secret_updated_at if row else None
        if version != state.get("secret_version"):
            state["secret_version"], state["creds"] = version, None
        on = integrations.enabled(db, NAME) and row is not None and bool(cfg["dcs"])
        return on, cfg


def main(argv: list[str]) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    if "--health" in argv:
        try:
            return 0 if time.time() - os.path.getmtime(HEARTBEAT) < 600 else 1
        except OSError:
            return 1
    from ..db import _sessionmaker
    with _sessionmaker()() as db:   # a run cut short by a restart
        db.execute(update(AdAssessment).where(AdAssessment.status == "running").values(
            status="failed", finished_at=datetime.now(UTC), error="interrupted (collector restarted)"))
        db.commit()
    if "--once" in argv:
        with _sessionmaker()() as db:
            cfg = _config(db)
            a = AdAssessment(status="requested", trigger="user", requested_by="cli", requested_at=datetime.now(UTC))
            db.add(a)
            db.commit()
            try:
                a = run_assessment(db, a, cfg, _creds())
                print(json.dumps({"assessment": a.id, "score": a.score, "dc": a.dc, **a.counts}))
                return 0
            except Exception as exc:  # noqa: BLE001 (printed for the operator)
                print(f"failed: {type(exc).__name__}: {exc}")
                return 1
    from .. import integrations
    from ..db import customer_scope
    states: dict[int, dict] = {}
    while True:
        _beat()
        try:
            with _sessionmaker()() as db:
                customers = integrations.customer_ids(db)
        except Exception as exc:  # noqa: BLE001 (database restart and the like)
            log.warning("ad: %s", exc)
            customers = []
        for cid in customers:
            with customer_scope(cid):
                turn(states.setdefault(cid, {"creds": None}))
        integrations.wait(60, (NAME,), lookups=False, assessments=True)


def turn(state: dict) -> None:
    """One customer's turn, inside its scope: its own domain controllers, service account, switch and schedule.
    Never raises: one customer's failure must not stop the others."""
    from ..db import _sessionmaker
    try:
        on, cfg = _control(state)
        if on:
            with _sessionmaker()() as db:
                a = next_assessment(db, cfg)
                if a is not None:
                    if state["creds"] is None:
                        state["creds"] = _creds()
                    a = run_assessment(db, a, cfg, state["creds"])
                    log.info("ad: assessment %s done, score %s", a.id, a.score)
    except VaultError as exc:
        log.warning("ad: %s", exc)
        state["creds"] = None
        try:
            with _sessionmaker()() as db:
                for a in db.execute(select(AdAssessment).where(AdAssessment.status == "requested")).scalars():
                    a.status, a.finished_at, a.error = "failed", datetime.now(UTC), str(exc)[:500]
                db.commit()
                set_status(db, error=str(exc))
        except Exception as again:  # noqa: BLE001
            log.warning("ad: %s", again)
    except Exception as exc:  # noqa: BLE001 (keep running; status and the assessment show the error)
        log.warning("ad: assessment failed: %s", exc)
        state["creds"] = None

def _beat() -> None:
    try:
        with open(HEARTBEAT, "w") as f:
            f.write(str(time.time()))
    except OSError:
        pass


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
