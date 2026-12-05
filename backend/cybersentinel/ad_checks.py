# ruff: noqa: E501  (finding text)
"""Active Directory security checks (module 7). Pure functions over what the read-only collector gathered, so they
can be tested without a domain. Each finding says what was found, why it matters and what to do; affected objects
are listed by name (no secrets are ever collected: no password hashes, no descriptions, no LAPS passwords).
"""

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

# userAccountControl flags
DISABLED = 0x2
PASSWD_NOTREQD = 0x20
REVERSIBLE = 0x80
DC_ACCOUNT = 0x2000
DONT_EXPIRE = 0x10000
UNCONSTRAINED = 0x80000
NOT_DELEGATED = 0x100000
DES_ONLY = 0x200000
NO_PREAUTH = 0x400000
PROTOCOL_TRANSITION = 0x1000000

# Privileged groups: label -> relative id in the domain (or a BUILTIN SID)
PRIVILEGED = {
    "Domain Admins": "-512", "Enterprise Admins": "-519", "Schema Admins": "-518", "Administrators": "S-1-5-32-544",
    "Account Operators": "S-1-5-32-548", "Server Operators": "S-1-5-32-549", "Print Operators": "S-1-5-32-550",
    "Backup Operators": "S-1-5-32-551", "Group Policy Creator Owners": "-520",
}
TIER0 = ("Domain Admins", "Enterprise Admins", "Schema Admins", "Administrators")
EOL_OS = ("windows xp", "windows vista", "windows 7", "windows 8", "server 2000", "server 2003", "server 2008",
          "server 2012", "windows 10")
WEIGHT = {"critical": 15, "high": 8, "medium": 3, "low": 1, "info": 0}
MAX_OBJECTS = 500


@dataclass
class Finding:
    check_id: str
    category: str      # privileged | kerberos | delegation | password | hygiene | configuration
    severity: str
    title: str
    summary: str
    recommendation: str
    objects: list[dict] = field(default_factory=list)
    total: int | None = None    # affected objects before the list was cut to MAX_OBJECTS

    @property
    def count(self) -> int:
        return self.total if self.total is not None else len(self.objects)


def _enabled(o: dict) -> bool:
    return not (o.get("uac", 0) & DISABLED)


def _days(dt: datetime | None, now: datetime) -> int | None:
    return None if dt is None else max(0, (now - dt).days)


def _obj(o: dict, info: str = "") -> dict:
    return {"name": o.get("name", "?"), "dn": o.get("dn", ""), **({"info": info} if info else {})}


def _age(dt: datetime | None, now: datetime) -> str:
    d = _days(dt, now)
    return "never" if d is None else f"{d} days ago"


def run(data: dict, now: datetime | None = None, stale_days: int = 90) -> list[Finding]:
    now = now or datetime.now(UTC)
    stale = now - timedelta(days=stale_days)
    users = data.get("users", [])
    computers = data.get("computers", [])
    dom = data.get("domain", {})
    by_dn = {u["dn"]: u for u in users}
    priv_dns: dict[str, list[str]] = {}
    for group, dns in (data.get("privileged") or {}).items():
        for dn in dns:
            priv_dns.setdefault(dn, []).append(group)
    priv = [by_dn[dn] for dn in priv_dns if dn in by_dn]
    priv_on = [u for u in priv if _enabled(u)]
    tier0 = [u for u in priv_on if set(priv_dns[u["dn"]]) & set(TIER0)]
    enabled_users = [u for u in users if _enabled(u)]
    out: list[Finding] = []

    def add(f: Finding) -> None:
        if f.objects or f.severity == "info":
            f.total = len(f.objects)            # the real number; only the stored list is capped
            f.objects = f.objects[:MAX_OBJECTS]
            out.append(f)

    # -- Privileged accounts -------------------------------------------------------------------------------------
    sev = "high" if len(tier0) > 10 else "medium" if len(tier0) > 5 else "info"
    add(Finding("privileged_members", "privileged", sev, f"{len(tier0)} enabled accounts with domain-wide administrator rights",
                "Members (direct or nested) of Domain Admins, Enterprise Admins, Schema Admins or Administrators. Each one can take over the whole domain if compromised.",
                "Keep this to a handful of named admin accounts used only for administration, separate from daily accounts. Remove service accounts from these groups.",
                [_obj(u, ", ".join(sorted(priv_dns[u["dn"]]))) for u in sorted(tier0, key=lambda x: x["name"])]))
    add(Finding("privileged_inactive", "privileged", "high", "Privileged accounts not used for a long time",
                f"Enabled privileged accounts that have not signed in for {stale_days} days or more. Unused admin accounts are a favourite target because nobody notices their use.",
                "Disable them, or remove them from the privileged groups.",
                [_obj(u, f"last sign-in {_age(u.get('last_logon'), now)}") for u in priv_on
                 if not u.get("last_logon") or u["last_logon"] < stale]))
    add(Finding("privileged_password_never_expires", "privileged", "high", "Privileged accounts whose password never expires",
                "These administrator passwords may be years old and reused elsewhere.",
                "Clear 'Password never expires', set long passphrases and rotate them; use a managed service account (gMSA) for services.",
                [_obj(u, f"password set {_age(u.get('pwd_last_set'), now)}") for u in priv_on if u.get("uac", 0) & DONT_EXPIRE]))
    add(Finding("privileged_kerberoastable", "kerberos", "critical", "Privileged accounts with a service principal name (Kerberoastable)",
                "Any domain user can request a ticket for these accounts and try to crack the password offline. A cracked password gives administrator rights.",
                "Remove the SPN, or move the service to a gMSA, and take the account out of privileged groups.",
                [_obj(u, ", ".join(u.get("spns", [])[:3])) for u in priv_on if u.get("spns") and u["name"].lower() != "krbtgt"]))
    protected = set(data.get("protected_users") or [])
    add(Finding("privileged_not_protected", "privileged", "medium", "Administrator accounts not in Protected Users",
                "Protected Users stops NTLM, weak Kerberos encryption and credential caching for its members.",
                "Add domain-wide administrator accounts (not service accounts) to the Protected Users group after testing.",
                [_obj(u) for u in tier0 if u["dn"] not in protected and u.get("rid") != 500]))
    add(Finding("privileged_delegatable", "delegation", "medium", "Administrator accounts that can be delegated",
                "Without 'Account is sensitive and cannot be delegated', a compromised server with delegation can act as these administrators.",
                "Tick 'Account is sensitive and cannot be delegated' on every administrator account.",
                [_obj(u) for u in tier0 if not u.get("uac", 0) & NOT_DELEGATED and u["dn"] not in protected]))
    add(Finding("admincount_orphans", "hygiene", "low", "Accounts marked as former administrators (adminCount=1)",
                "These accounts were once in a protected group and keep locked-down permissions that are no longer managed.",
                "Review them; clear adminCount and re-enable permission inheritance if they are no longer privileged.",
                [_obj(u) for u in enabled_users if u.get("admin_count") and u["dn"] not in priv_dns and u["name"].lower() != "krbtgt"]))

    # -- Kerberos ------------------------------------------------------------------------------------------------
    add(Finding("kerberoastable", "kerberos", "high", "User accounts with a service principal name (Kerberoastable)",
                "Any domain user can request a ticket for these accounts and attack the password offline.",
                "Use gMSAs for services, or give each service account a random password of 25+ characters and AES-only encryption.",
                [_obj(u, f"password set {_age(u.get('pwd_last_set'), now)}") for u in enabled_users
                 if u.get("spns") and u["name"].lower() != "krbtgt" and u["dn"] not in priv_dns]))
    add(Finding("asrep_roastable", "kerberos", "high", "Accounts that do not require Kerberos pre-authentication",
                "Anyone on the network can ask for data encrypted with these passwords and crack it offline (AS-REP roasting), without an account.",
                "Turn pre-authentication back on ('Do not require Kerberos preauthentication' off).",
                [_obj(u) for u in enabled_users if u.get("uac", 0) & NO_PREAUTH]))
    krbtgt = next((u for u in users if u["name"].lower() == "krbtgt"), None)
    if krbtgt and _days(krbtgt.get("pwd_last_set"), now) is not None and _days(krbtgt["pwd_last_set"], now) > 180:
        add(Finding("krbtgt_password_age", "kerberos", "high", "krbtgt password not changed for a long time",
                    f"The krbtgt password signs every Kerberos ticket. It was last changed {_age(krbtgt['pwd_last_set'], now)}; a stolen old key allows forged 'golden' tickets.",
                    "Reset the krbtgt password twice, at least 10 hours apart (Microsoft's New-KrbtgtKeys script), and then every 180 days.",
                    [_obj(krbtgt, f"password set {_age(krbtgt['pwd_last_set'], now)}")]))
    add(Finding("des_only", "kerberos", "medium", "Accounts limited to DES Kerberos encryption",
                "DES is broken; tickets for these accounts can be decrypted.",
                "Clear 'Use only Kerberos DES encryption types for this account'.",
                [_obj(u) for u in enabled_users if u.get("uac", 0) & DES_ONLY]))

    # -- Delegation ----------------------------------------------------------------------------------------------
    dcs = [c for c in computers if c.get("uac", 0) & DC_ACCOUNT or c.get("primary_group") in (516, 521)]
    dc_dns = {c["dn"] for c in dcs}
    add(Finding("unconstrained_delegation", "delegation", "critical", "Unconstrained delegation outside domain controllers",
                "Every user who signs in to these systems leaves a reusable ticket there. Compromising one of them can give domain administrator rights.",
                "Switch to constrained or resource-based delegation, or remove 'Trust this computer for delegation to any service'.",
                [_obj(o, "computer" if o in computers else "user") for o in [*computers, *enabled_users]
                 if o.get("uac", 0) & UNCONSTRAINED and o["dn"] not in dc_dns and _enabled(o)]))
    add(Finding("protocol_transition", "delegation", "medium", "Constrained delegation with protocol transition",
                "These accounts can obtain tickets as any user to the listed services without that user's password.",
                "Check that each listed service is needed; prefer Kerberos-only constrained delegation.",
                [_obj(o, ", ".join(o.get("delegate_to", [])[:3])) for o in [*computers, *enabled_users]
                 if o.get("uac", 0) & PROTOCOL_TRANSITION and _enabled(o)]))
    add(Finding("rbcd", "delegation", "low", "Resource-based constrained delegation configured",
                "Other accounts may impersonate users to these computers. Expected for some applications; unexpected entries are a common attack path.",
                "Confirm each entry is intended.",
                [_obj(c) for c in computers if c.get("rbcd") and _enabled(c)]))

    # -- Passwords -----------------------------------------------------------------------------------------------
    add(Finding("password_not_required", "password", "high", "Accounts allowed to have an empty password",
                "The 'password not required' flag lets these accounts have no password at all.",
                "Clear the flag (userAccountControl PASSWD_NOTREQD) and set a password.",
                [_obj(u) for u in enabled_users if u.get("uac", 0) & PASSWD_NOTREQD]))
    add(Finding("reversible_encryption", "password", "high", "Passwords stored with reversible encryption",
                "These passwords can be recovered in clear text by anyone who can read the directory database.",
                "Clear 'Store password using reversible encryption' and have the users change their passwords.",
                [_obj(u) for u in enabled_users if u.get("uac", 0) & REVERSIBLE]))
    add(Finding("password_never_expires", "password", "medium", "User accounts whose password never expires",
                "Old passwords are more likely to be known from other breaches.",
                "Limit 'Password never expires' to accounts with long random passwords (or gMSAs); review the rest.",
                [_obj(u, f"password set {_age(u.get('pwd_last_set'), now)}") for u in enabled_users
                 if u.get("uac", 0) & DONT_EXPIRE and u["dn"] not in priv_dns]))
    add(Finding("password_old", "password", "low", "Passwords not changed for more than a year",
                "Enabled accounts with passwords older than 365 days.",
                "Review these accounts; rotate service account passwords or move them to gMSAs.",
                [_obj(u, f"password set {_age(u.get('pwd_last_set'), now)}") for u in enabled_users
                 if u.get("pwd_last_set") and u["pwd_last_set"] < now - timedelta(days=365) and u["name"].lower() != "krbtgt"]))
    issues = []
    if dom.get("min_pwd_length") is not None and dom["min_pwd_length"] < 12:
        issues.append({"name": "Minimum password length", "info": f"{dom['min_pwd_length']} (recommended 14 or more)"})
    if dom.get("lockout_threshold") == 0:
        issues.append({"name": "Account lockout", "info": "off: unlimited password guessing"})
    if dom.get("pwd_properties") is not None and not dom["pwd_properties"] & 1:
        issues.append({"name": "Password complexity", "info": "off"})
    if dom.get("pwd_history") is not None and dom["pwd_history"] < 12:
        issues.append({"name": "Password history", "info": f"{dom['pwd_history']} (recommended 24)"})
    weak = any(i["name"] in ("Account lockout", "Password complexity") for i in issues) or (dom.get("min_pwd_length") or 99) < 8
    add(Finding("password_policy", "password", "high" if weak else "medium", "Weak default domain password policy",
                "The Default Domain Policy settings that apply to every account without a fine-grained policy.",
                "Set a minimum length of 14+ (or 12 with MFA everywhere), lockout after 5-10 failures, complexity on, history 24.",
                issues))

    # -- Hygiene -------------------------------------------------------------------------------------------------
    add(Finding("stale_users", "hygiene", "medium", f"Enabled users inactive for {stale_days}+ days",
                "Forgotten accounts can be used without anyone noticing.",
                "Disable them after checking with their owners; review leavers' processes.",
                [_obj(u, f"last sign-in {_age(u.get('last_logon'), now)}") for u in enabled_users
                 if (not u.get("last_logon") or u["last_logon"] < stale) and u["name"].lower() not in ("krbtgt", "guest")
                 and (u.get("created") is None or u["created"] < stale)]))
    add(Finding("stale_computers", "hygiene", "low", f"Enabled computers inactive for {stale_days}+ days",
                "Computer accounts of machines that are gone can be taken over.",
                "Disable and later delete them.",
                [_obj(c, f"last sign-in {_age(c.get('last_logon'), now)}") for c in computers
                 if _enabled(c) and (not c.get("last_logon") or c["last_logon"] < stale)]))
    add(Finding("unsupported_os", "hygiene", "high", "Computers with an unsupported Windows version",
                "No more security updates for these systems.",
                "Upgrade or isolate them; plan replacement.",
                [_obj(c, c.get("os", "")) for c in computers if _enabled(c) and any(x in (c.get("os") or "").lower() for x in EOL_OS)
                 and (c.get("last_logon") or now) >= stale]))
    members = [c for c in computers if _enabled(c) and c["dn"] not in dc_dns and "windows" in (c.get("os") or "").lower()]
    with_laps = [c for c in members if c.get("laps")]
    if members:
        missing = [c for c in members if not c.get("laps")]
        add(Finding("laps_missing", "hygiene", "high" if not with_laps else "medium",
                    "LAPS not in use" if not with_laps else "Computers without LAPS",
                    f"{len(with_laps)} of {len(members)} Windows computers have a managed local administrator password. Without LAPS, a shared local admin password lets an attacker move from one machine to all.",
                    "Deploy Windows LAPS (built into current Windows) to every workstation and member server.",
                    [_obj(c, c.get("os", "")) for c in missing]))
    guest = next((u for u in users if u.get("rid") == 501), None)
    if guest and _enabled(guest):
        add(Finding("guest_enabled", "hygiene", "high", "Guest account enabled", "The built-in Guest account is enabled.",
                    "Disable the Guest account.", [_obj(guest)]))
    admin = next((u for u in users if u.get("rid") == 500), None)
    if admin and _enabled(admin) and (_days(admin.get("pwd_last_set"), now) or 0) > 365:
        add(Finding("builtin_admin_password", "privileged", "medium", "Built-in Administrator password is old",
                    f"The built-in Administrator (RID 500) password was set {_age(admin.get('pwd_last_set'), now)}; this account cannot be locked out.",
                    "Set a long random password, store it in a vault, and use named admin accounts instead.", [_obj(admin)]))
    add(Finding("sid_history", "hygiene", "medium", "Accounts with SID history",
                "SID history grants the rights of another account; left over from migrations, and a known persistence trick.",
                "Remove SID history once migrations are complete.",
                [_obj(u) for u in enabled_users if u.get("sid_history")]))

    # -- Domain configuration ------------------------------------------------------------------------------------
    if (dom.get("machine_quota") or 0) > 0:
        add(Finding("machine_account_quota", "configuration", "medium", "Any user can join computers to the domain",
                    f"ms-DS-MachineAccountQuota is {dom['machine_quota']}: every user can create computer accounts, a step in several privilege escalation attacks.",
                    "Set ms-DS-MachineAccountQuota to 0 and delegate domain join to a dedicated group.",
                    [{"name": "ms-DS-MachineAccountQuota", "info": str(dom["machine_quota"])}]))
    if dom.get("level") is not None and dom["level"] < 7:
        names = {0: "2000", 1: "2003 interim", 2: "2003", 3: "2008", 4: "2008 R2", 5: "2012", 6: "2012 R2"}
        add(Finding("functional_level", "configuration", "low", "Old domain functional level",
                    f"Domain functional level Windows Server {names.get(dom['level'], dom['level'])} misses newer protections.",
                    "Raise the functional level after all domain controllers run a supported Windows Server version.",
                    [{"name": "Domain functional level", "info": names.get(dom["level"], str(dom["level"]))}]))
    if data.get("recycle_bin") is False:
        add(Finding("recycle_bin", "configuration", "low", "AD Recycle Bin is off",
                    "Deleted objects cannot be restored with their attributes and group memberships.",
                    "Enable the AD Recycle Bin (it cannot be turned off again; check first).",
                    [{"name": "AD Recycle Bin", "info": "off"}]))
    risky = [t for t in data.get("trusts", []) if t.get("type") != "forest-internal" and not (t.get("attributes", 0) & 0x4)
             and not (t.get("attributes", 0) & 0x8) and t.get("direction", 0) & 1]
    add(Finding("trust_sid_filtering", "configuration", "medium", "Trusts without SID filtering",
                "Inbound external trusts without SID filtering let the other domain claim any SID, including your administrators.",
                "Enable SID filtering (quarantine) on external trusts.",
                [{"name": t.get("name", "?"), "info": f"direction {t.get('direction')}, attributes {t.get('attributes')}"} for t in risky]))
    out.sort(key=lambda f: (-WEIGHT[f.severity], -f.count))
    return out


def score(findings: list[Finding]) -> int:
    """100 = no findings; each finding takes points by severity (capped per finding), never below 0."""
    return max(0, 100 - sum(WEIGHT[f.severity] for f in findings))
