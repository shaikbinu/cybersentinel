# ruff: noqa: E501  (finding text)
"""Active Directory deep assessment (module 7, on demand). Pure functions over what the read-only collector read:
the permissions (owner and DACL) of the objects that control the domain, Certificate Services templates, and a few
exposure settings. Nothing here touches a domain controller and nothing is ever tried: a finding says that a
permission or setting would allow an attack, and how to remove it.

Limits, shown in the report: deny entries are not subtracted (a finding may already be blocked by a deny entry),
and takeover paths are one step deep (principal -> right -> key object).
"""

import struct
import uuid
from dataclasses import dataclass

from .ad_checks import Finding

# Access mask bits (ADS_RIGHTS_ENUM)
GENERIC_ALL = 0x10000000
GENERIC_WRITE = 0x40000000
WRITE_DAC = 0x00040000
WRITE_OWNER = 0x00080000
DS_CREATE_CHILD = 0x00000001
DS_SELF = 0x00000008
DS_WRITE_PROP = 0x00000020
DS_CONTROL_ACCESS = 0x00000100
FULL = 0x000F01FF

INHERIT_ONLY = 0x08
OBJECT_TYPE_PRESENT = 0x1
INHERITED_TYPE_PRESENT = 0x2

# Schema and extended-right GUIDs
G_GET_CHANGES = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
G_GET_CHANGES_ALL = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
G_MEMBER = "bf9679c0-0de6-11d0-a285-00aa003049e2"
G_GPLINK = "f30e3bbe-9ff0-11d1-b603-0000f80367c1"
G_ENROLL = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
G_AUTOENROLL = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"

# Extended key usages that allow signing in as someone (client authentication)
AUTH_EKUS = {"1.3.6.1.5.5.7.3.2", "1.3.6.1.5.2.3.4", "1.3.6.1.4.1.311.20.2.2", "2.5.29.37.0"}
ANY_PURPOSE = "2.5.29.37.0"
REQUEST_AGENT = "1.3.6.1.4.1.311.20.2.1"
ENROLLEE_SUPPLIES_SUBJECT = 0x1
PEND_ALL_REQUESTS = 0x2
NO_SECURITY_EXTENSION = 0x80000

WELL_KNOWN = {"S-1-1-0": "Everyone", "S-1-5-7": "Anonymous", "S-1-5-11": "Authenticated Users", "S-1-5-18": "SYSTEM",
              "S-1-5-9": "Enterprise Domain Controllers", "S-1-5-10": "Self", "S-1-3-0": "Creator Owner",
              "S-1-5-32-544": "Administrators", "S-1-5-32-545": "Users", "S-1-5-32-548": "Account Operators",
              "S-1-5-32-549": "Server Operators", "S-1-5-32-550": "Print Operators", "S-1-5-32-551": "Backup Operators",
              "S-1-5-32-554": "Pre-Windows 2000 Compatible Access", "S-1-5-32-561": "Terminal Server License Servers"}
RID_NAMES = {"500": "Administrator", "512": "Domain Admins", "513": "Domain Users", "515": "Domain Computers",
             "516": "Domain Controllers", "518": "Schema Admins", "519": "Enterprise Admins", "520": "Group Policy Creator Owners",
             "498": "Enterprise Read-only Domain Controllers", "521": "Read-only Domain Controllers", "526": "Key Admins",
             "527": "Enterprise Key Admins"}

DEEP_CATEGORIES = ("permissions", "certificates", "exposure")


@dataclass
class Ace:
    allow: bool
    flags: int
    mask: int
    sid: str
    object_type: str | None = None


def _sid(b: bytes, off: int = 0) -> tuple[str, int]:
    count = b[off + 1]
    auth = int.from_bytes(b[off + 2:off + 8], "big")
    subs = struct.unpack_from("<" + "I" * count, b, off + 8)
    return f"S-{b[off]}-{auth}" + "".join(f"-{s}" for s in subs), 8 + 4 * count


def parse_sd(b: bytes | None) -> dict:
    """Self-relative SECURITY_DESCRIPTOR -> owner SID and the DACL's allow and deny entries."""
    if not b or len(b) < 20:
        return {"owner": None, "aces": []}
    _, _, _, owner_off, _, _, dacl_off = struct.unpack_from("<BBHIIII", b, 0)
    owner = _sid(b, owner_off)[0] if owner_off else None
    aces: list[Ace] = []
    if dacl_off:
        _, _, _, count, _ = struct.unpack_from("<BBHHH", b, dacl_off)
        pos = dacl_off + 8
        for _ in range(count):
            atype, aflags, size = struct.unpack_from("<BBH", b, pos)
            body = pos + 4
            if atype in (0x00, 0x01):                      # ACCESS_ALLOWED / ACCESS_DENIED
                mask = struct.unpack_from("<I", b, body)[0]
                aces.append(Ace(atype == 0x00, aflags, mask, _sid(b, body + 4)[0]))
            elif atype in (0x05, 0x06):                    # ACCESS_ALLOWED_OBJECT / ACCESS_DENIED_OBJECT
                mask, oflags = struct.unpack_from("<II", b, body)
                p = body + 8
                otype = None
                if oflags & OBJECT_TYPE_PRESENT:
                    otype = str(uuid.UUID(bytes_le=bytes(b[p:p + 16])))
                    p += 16
                if oflags & INHERITED_TYPE_PRESENT:
                    p += 16
                aces.append(Ace(atype == 0x05, aflags, mask, _sid(b, p)[0], otype))
            pos += size
    return {"owner": owner, "aces": aces}


def is_admin(sid: str | None, domain_sid: str) -> bool:
    """Principals that are expected to control the domain."""
    if sid is None:
        return False
    if sid in ("S-1-5-18", "S-1-5-32-544", "S-1-5-9", "S-1-5-10", "S-1-3-0"):
        return True
    if sid.startswith("S-1-5-21-") and sid.rsplit("-", 1)[1] in ("512", "516", "518", "519", "498", "521", "526", "527"):
        return True
    return sid == f"{domain_sid}-500"


def is_low_priv(sid: str, domain_sid: str) -> bool:
    """Principals that contain (almost) every user or computer."""
    return sid in ("S-1-1-0", "S-1-5-7", "S-1-5-11", "S-1-5-32-545", "S-1-5-32-554") or sid in (
        f"{domain_sid}-513", f"{domain_sid}-515")


def name_of(sid: str | None, names: dict[str, str]) -> str:
    if sid is None:
        return "?"
    if sid in names:
        return names[sid]
    if sid in WELL_KNOWN:
        return WELL_KNOWN[sid]
    rid = sid.rsplit("-", 1)[-1]
    return RID_NAMES.get(rid, sid) if sid.startswith("S-1-5-21-") else sid


def control_rights(ace: Ace, kind: str) -> list[str]:
    """Rights in one allow entry that give control of an object of this kind (domain | group | ou | gpo | template | pki)."""
    if not ace.allow or ace.flags & INHERIT_ONLY:
        return []
    m, ot = ace.mask, ace.object_type
    out = []
    if m & GENERIC_ALL or (m & FULL) == FULL:
        return ["full control"]
    if m & WRITE_DAC:
        out.append("change permissions")
    if m & WRITE_OWNER:
        out.append("take ownership")
    if m & GENERIC_WRITE or (m & DS_WRITE_PROP and ot is None):
        out.append("write all properties")
    elif m & DS_WRITE_PROP and ot == G_MEMBER and kind == "group":
        out.append("change membership")
    elif m & DS_WRITE_PROP and ot == G_GPLINK and kind in ("domain", "ou"):
        out.append("link group policies")
    if m & DS_SELF and ot in (None, G_MEMBER) and kind == "group":
        out.append("add self to group")
    if m & DS_CONTROL_ACCESS and ot is None and kind in ("domain", "group"):
        out.append("all extended rights")
    if m & DS_CREATE_CHILD and kind in ("ou", "pki") and ot is None:
        out.append("create objects")
    return out


def _replication(sd: dict) -> dict[str, set[str]]:
    """Per principal: which replication rights it has on the domain root."""
    got: dict[str, set[str]] = {}
    for a in sd["aces"]:
        if not a.allow or a.flags & INHERIT_ONLY:
            continue
        if a.mask & GENERIC_ALL or (a.mask & DS_CONTROL_ACCESS and a.object_type is None):
            got.setdefault(a.sid, set()).update({G_GET_CHANGES, G_GET_CHANGES_ALL})
        elif a.mask & DS_CONTROL_ACCESS and a.object_type in (G_GET_CHANGES, G_GET_CHANGES_ALL):
            got.setdefault(a.sid, set()).add(a.object_type)
    return got


def _principal(sid: str, names: dict[str, str], domain_sid: str) -> str:
    n = name_of(sid, names)
    return f"{n} (every user)" if is_low_priv(sid, domain_sid) else n


def run(deep: dict) -> list[Finding]:
    dsid = deep.get("domain_sid", "")
    names = deep.get("names", {})
    out: list[Finding] = []

    def add(f: Finding) -> None:
        if f.objects:
            f.total = len(f.objects)
            out.append(f)

    # -- Who can take over the domain ---------------------------------------------------------------------------
    root = next((o for o in deep.get("objects", []) if o["kind"] == "domain"), None)
    if root:
        rep = _replication(root["sd"])
        dcsync = [s for s, r in rep.items() if {G_GET_CHANGES, G_GET_CHANGES_ALL} <= r and not is_admin(s, dsid)]
        add(Finding("dcsync_rights", "permissions", "critical", "Accounts that can copy every password hash (DCSync rights)",
                    "These principals hold both 'Replicating Directory Changes' rights on the domain. They can ask a domain controller for the password hash of any account, including krbtgt and the domain administrators.",
                    "Remove the two replication rights from these principals (only domain controllers and the built-in administrator groups need them). Check first whether a product such as Azure AD Connect really needs them, and if so, protect that account like a domain administrator.",
                    [{"name": _principal(s, names, dsid), "info": "Replicating Directory Changes + All"} for s in sorted(dcsync)]))
    rows: dict[str, list[dict]] = {"domain": [], "adminsdholder": [], "group": [], "ou": [], "gpo": []}
    owners: list[dict] = []
    for o in deep.get("objects", []):
        kind = o["kind"]
        group = "group" if kind == "group" else kind
        if group not in rows:
            continue
        seen: dict[str, set[str]] = {}
        for a in o["sd"]["aces"]:
            if is_admin(a.sid, dsid):
                continue
            rights = control_rights(a, "group" if kind in ("group", "adminsdholder") else kind)
            if rights:
                seen.setdefault(a.sid, set()).update(rights)
        for s, rights in sorted(seen.items()):
            rows[group].append({"name": _principal(s, names, dsid), "info": f"{', '.join(sorted(rights))} on {o['label']}",
                                "dn": o["dn"], "low": is_low_priv(s, dsid)})
        own = o["sd"].get("owner")
        if own and not is_admin(own, dsid) and not (kind == "gpo" and own.endswith("-520")):
            owners.append({"name": name_of(own, names), "info": f"owner of {o['label']}", "dn": o["dn"]})

    def sev(items: list[dict], base: str = "high") -> str:
        return "critical" if any(i.get("low") for i in items) or base == "critical" else base

    def clean(items: list[dict]) -> list[dict]:
        return [{k: v for k, v in i.items() if k != "low"} for i in items]

    add(Finding("domain_root_control", "permissions", sev(rows["domain"]), "Non-administrators with control of the domain object",
                "Rights on the domain object let these principals grant themselves DCSync rights, change domain-wide settings or link group policies to every computer.",
                "Remove these permissions from the domain object (Active Directory Users and Computers, domain, Properties, Security, Advanced).",
                clean(rows["domain"])))
    add(Finding("adminsdholder_control", "permissions", "critical", "Non-administrators with rights on AdminSDHolder",
                "AdminSDHolder's permissions are copied to every administrator account and group every hour. A right here is a right over all domain administrators, and it comes back if removed only from the admin accounts.",
                "Remove these entries from CN=AdminSDHolder,CN=System; the change spreads to the protected accounts within an hour.",
                clean(rows["adminsdholder"])))
    add(Finding("privileged_group_control", "permissions", sev(rows["group"], "critical"), "Non-administrators who can change administrator groups",
                "These principals can add any account, including their own, to an administrator group such as Domain Admins.",
                "Remove these permissions from the groups (and from AdminSDHolder if they reappear).",
                clean(rows["group"])))
    add(Finding("dc_ou_control", "permissions", sev(rows["ou"]), "Non-administrators with control of the Domain Controllers OU",
                "With rights on the Domain Controllers OU, a principal can link a group policy that runs code on every domain controller.",
                "Remove these permissions from OU=Domain Controllers.",
                clean(rows["ou"])))
    add(Finding("gpo_control", "permissions", sev(rows["gpo"]), "Non-administrators who can edit group policies applied to the whole domain or to domain controllers",
                "Editing these group policies runs code or changes security settings on every computer they apply to, including domain controllers.",
                "Limit editing of these GPOs to domain administrators (Group Policy Management, Delegation tab).",
                clean(rows["gpo"])))
    add(Finding("key_object_owner", "permissions", "high", "Key objects owned by a non-administrator",
                "The owner of an object can always change its permissions, so owning a key object is the same as controlling it.",
                "Make Domain Admins the owner of these objects (Security, Advanced, Owner).",
                owners))

    # -- Certificate Services ----------------------------------------------------------------------------------
    esc: dict[str, list[dict]] = {"esc1": [], "esc2": [], "esc3": [], "esc4": [], "esc9": []}
    for t in deep.get("templates", []):
        if not t.get("published"):
            continue
        sd = t["sd"]
        enrollers = sorted({a.sid for a in sd["aces"] if a.allow and not a.flags & INHERIT_ONLY and is_low_priv(a.sid, dsid)
                            and (a.mask & GENERIC_ALL or (a.mask & DS_CONTROL_ACCESS and a.object_type in (None, G_ENROLL, G_AUTOENROLL)))})
        writers = sorted({a.sid for a in sd["aces"] if not is_admin(a.sid, dsid) and control_rights(a, "template")})
        label = t.get("display") or t["name"]
        who = ", ".join(_principal(s, names, dsid) for s in enrollers)
        ekus = set(t.get("ekus") or [])
        approval = bool((t.get("enroll_flag") or 0) & PEND_ALL_REQUESTS) or (t.get("ra_sigs") or 0) > 0
        if enrollers and not approval:
            if (t.get("name_flag") or 0) & ENROLLEE_SUPPLIES_SUBJECT and (not ekus or ekus & AUTH_EKUS):
                esc["esc1"].append({"name": label, "info": f"enrol: {who}"})
            if not ekus or ANY_PURPOSE in ekus:
                esc["esc2"].append({"name": label, "info": f"enrol: {who}; EKU: {'none' if not ekus else 'Any Purpose'}"})
            if REQUEST_AGENT in ekus:
                esc["esc3"].append({"name": label, "info": f"enrol: {who}"})
            if (t.get("enroll_flag") or 0) & NO_SECURITY_EXTENSION and (not ekus or ekus & AUTH_EKUS):
                esc["esc9"].append({"name": label, "info": f"enrol: {who}"})
        if writers:
            esc["esc4"].append({"name": label, "info": "can be changed by " + ", ".join(_principal(s, names, dsid) for s in writers)})
    add(Finding("adcs_esc1", "certificates", "critical", "Certificate templates that let any user request a certificate for someone else (ESC1)",
                "Any user can enrol in these published templates, choose the name in the certificate and use it to sign in, for example as a domain administrator.",
                "Turn off 'Supply in the request' on the template's Subject Name tab, or require CA manager approval, or limit enrolment to the accounts that need it.",
                esc["esc1"]))
    add(Finding("adcs_esc2", "certificates", "high", "Templates usable for any purpose by any user (ESC2)",
                "Certificates from these templates have no usage limit, so they can be used to sign in or to request certificates for others.",
                "Set specific extended key usages, or limit enrolment and require manager approval.",
                esc["esc2"]))
    add(Finding("adcs_esc3", "certificates", "high", "Enrolment agent templates open to any user (ESC3)",
                "An enrolment agent certificate lets its holder request certificates on behalf of other users.",
                "Limit enrolment to the few accounts that act as enrolment agents and restrict agents on the CA.",
                esc["esc3"]))
    add(Finding("adcs_esc4", "certificates", "critical", "Certificate templates that non-administrators can change (ESC4)",
                "Whoever can change a template can make it vulnerable (for example to ESC1) and then use it.",
                "Remove write, full control and ownership rights on these templates from everyone but the PKI administrators.",
                esc["esc4"]))
    add(Finding("adcs_esc9", "certificates", "medium", "Sign-in templates without the security extension (ESC9)",
                "Certificates from these templates do not carry the account's SID, which weakens the link between certificate and account.",
                "Clear CT_FLAG_NO_SECURITY_EXTENSION on these templates and keep strong certificate mapping enforced on the DCs.",
                esc["esc9"]))
    pki = []
    for o in deep.get("pki_objects", []):
        rights: dict[str, set[str]] = {}
        for a in o["sd"]["aces"]:
            if not is_admin(a.sid, dsid):
                r = control_rights(a, "pki")
                if r:
                    rights.setdefault(a.sid, set()).update(r)
        pki += [{"name": _principal(s, names, dsid), "info": f"{', '.join(sorted(r))} on {o['label']}"} for s, r in sorted(rights.items())]
    add(Finding("adcs_object_control", "certificates", "critical" if any("every user" in p["name"] for p in pki) else "high",
                "Non-administrators with control of Certificate Services objects (ESC5, ESC7)",
                "Control of the CA, the template container or NTAuthCertificates lets a principal issue or trust certificates for any account.",
                "Remove these permissions; only Enterprise Admins and the PKI administrators should control these objects.",
                pki))

    # -- Exposure ----------------------------------------------------------------------------------------------
    x = deep.get("extra", {})
    if (x.get("dsheuristics") or "")[6:7] == "2":
        add(Finding("anonymous_ldap", "exposure", "high", "Anonymous LDAP access is turned on",
                    "dSHeuristics allows anonymous (not signed-in) LDAP operations: anyone on the network may read the directory.",
                    "Set the 7th character of dSHeuristics back to 0 (CN=Directory Service,CN=Windows NT,CN=Services,CN=Configuration).",
                    [{"name": "dSHeuristics", "info": x["dsheuristics"]}]))
    anon = [m for m in x.get("prewin2000", []) if m.upper().startswith(("CN=S-1-1-0,", "CN=S-1-5-7,"))]
    add(Finding("prewin2000_anonymous", "exposure", "high", "Pre-Windows 2000 Compatible Access includes Everyone or Anonymous",
                "This group can read most user and group information; with Everyone or Anonymous in it, so can unauthenticated users.",
                "Remove Everyone and Anonymous Logon from the group (Authenticated Users is enough for old applications).",
                [{"name": m.split(",")[0][3:], "dn": m} for m in anon]))
    add(Finding("userpassword_attribute", "exposure", "high", "Accounts with a password stored in a readable attribute",
                "userPassword or unixUserPassword is set on these accounts. These attributes are often readable by other users and may hold a password in clear text. (Only their presence was checked; the values were not read.)",
                "Clear the attributes and change the passwords of these accounts.",
                [{"name": n, "dn": d} for n, d in x.get("userpassword", [])]))
    add(Finding("dnsadmins_members", "exposure", "medium", "Members of DnsAdmins",
                "DnsAdmins members can make the DNS service on a domain controller load code, which gives them control of the DC.",
                "Keep DnsAdmins empty or limited to domain administrators.",
                [{"name": d.split(",")[0][3:], "dn": d} for d in x.get("dnsadmins", [])]))
    perm = [{"name": d.split(",")[0][3:], "dn": d, "info": g} for g in ("Schema Admins", "Enterprise Admins")
            for d in x.get(g, [])]
    add(Finding("permanent_forest_admins", "exposure", "medium", "Permanent members of Schema Admins or Enterprise Admins",
                "These groups are only needed for forest changes. Permanent members are an unnecessary target.",
                "Keep both groups empty and add an administrator only for the duration of a change.",
                perm))
    dup: dict[str, list[str]] = {}
    for n, spns in x.get("spns", []):
        for s in spns:
            dup.setdefault(s.lower(), []).append(n)
    add(Finding("duplicate_spn", "exposure", "low", "Duplicate service principal names",
                "The same SPN on two accounts breaks Kerberos for that service and can hide a rogue registration.",
                "Remove the extra SPN (setspn -X lists them).",
                [{"name": s, "info": ", ".join(sorted(set(v)))} for s, v in sorted(dup.items()) if len(set(v)) > 1]))
    out.sort(key=lambda f: ({"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.severity, 4), -f.count))
    return out
