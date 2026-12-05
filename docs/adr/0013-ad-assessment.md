# ADR 0013: Active Directory assessment by a read-only LDAPS collector
Status: Accepted (5 Dec 2026)

Context: Module 7 is the flagship read-only Active Directory security assessment. SB wants the domain controllers,
domain and service account entered on the Integrations page, not in chat or on the command line. The assessment
must never change the directory and must work without domain administrator rights.

Decision:
- A dedicated container (cs-ad, 172.31.10.21 on the edge network) runs the collector. The nftables guard (step 14)
  lets it open TCP 636 (LDAPS) and TCP 389 to the addresses in the nftables set `ad_dcs` only; no other host, port,
  UDP or internet. See the addendum "DC addresses edited on the dashboard" for how the set is filled.
- Settings on the Integrations page: domain controller addresses (in failover order), domain DNS name, LDAPS or
  StartTLS (plain LDAP and unencrypted binds are not offered), interval and inactivity threshold. The service
  account and its password go to OpenBao `kv/connectors/active_directory` through the API's AppRole and are
  never shown back. The collector has its own AppRole (`cs-ad`) that reads only that path; the intel worker is
  denied it.
- Domain controller certificates are pinned per DC (SHA-256 of the certificate). A connection test shows each
  DC's certificate; an administrator compares and trusts them on the page. No password is sent to a DC whose
  certificate does not match. Self-signed and internal-CA certificates work the same way.
- Read-only by construction: ldap3 `read_only=True` refuses add, modify, delete and rename in the client; only
  search and bind are used. The collector refuses to request password hashes, descriptions, LAPS or BitLocker
  secrets (a deny list checked on every search). Only object names, distinguished names, flags and dates are
  stored with the findings.
- 30 checks in `ad_checks.py` (pure functions, unit-tested): privileged groups (nested), inactive and
  non-expiring admins, Kerberoastable and AS-REP roastable accounts, krbtgt age, DES, unconstrained / protocol
  transition / resource-based delegation, password flags and default policy, stale users and computers,
  unsupported Windows, LAPS coverage, Guest, built-in Administrator, SID history, machine account quota,
  functional level, AD Recycle Bin, trusts without SID filtering. Score = 100 minus a weight per finding
  (critical 15, high 8, medium 3, low 1).
- Runs every 24 hours by default, on request ("Run assessment now", `assessments.run`, audited), retries
  hourly after a failure. The last 60 assessments are kept.

Not done: weak, reused or breached password checks. They need the NT hashes, which means directory replication
rights (DCSync) for the service account, a domain-compromise-level permission. Left out on purpose; it would be a
separate, explicitly approved decision.

Consequences: SB enters everything on the Integrations page after one deploy step. Adding a domain controller
later means re-running step 36 with the full list. If a DC certificate is renewed, the test shows the new
fingerprint and the administrator trusts it again; until then that DC is skipped and the next one is used.

## Addendum: plain LDAP for the proof of concept (5 Dec 2026)

The customer's domain controllers have no certificate, and SB decided not to change the DCs for the POC. A third
connection mode, `ldap` (TCP 389, no TLS), was added on SB's decision:
- explicit choice on the Integrations page with a confirmation; audited as `integration.unencrypted_connection`;
  "Not encrypted" shown on the Integrations row and on the Active Directory and Password Audit pages;
- the account signs in with NTLM (ldap3), so the password itself is never sent; a simple bind without TLS is
  still never made. The directory data that is read crosses the LAN unencrypted;
- no certificate pinning in this mode (there is no certificate); same DC allowlist and firewall (TCP 389 was
  already open);
- if a DC requires LDAP signing (Windows Server 2025 default, or the "Domain controller: LDAP server signing
  requirements" policy), the bind is refused and the test says so; then a DC certificate and ldaps are needed.
ldap3 cannot sign or seal NTLM/Kerberos sessions, so a signed-but-plain mode is not available.

## Addendum: DC addresses edited on the dashboard (5 Dec 2026)

SB wants the domain controller addresses editable on the dashboard, not fixed by a deploy step. Same pattern as
the internet-access approvals (ADR 0012):
- The addresses are a setting of the Active Directory card. Changing them needs `connectors.manage` and a fresh
  MFA code (each code works once); the change is audited (`integration.ad_dcs_changed`, old and new list).
- Only private IPv4 addresses (10/8, 172.16/12, 192.168/16), never this server's container networks (172.31/16),
  at most 4.
- The root host helper `cs-firewall-sync` (systemd timer, every minute) reads the list from the API container,
  re-validates it with the same rules, and replaces the elements of the nftables set `inet cs_guard ad_dcs`. The
  rules around the set are fixed (source 172.31.10.21, TCP 389 and 636, TCP only). It compares with the live set,
  so it also restores the list after a reboot, keeps it in `/etc/cybersentinel/ad-dcs.txt` for step 14, and
  reports what it applied (audited `firewall.ad_dcs_applied`); the card shows whether the firewall is in step.
- Step 36 takes no addresses any more; it runs once to create the collector's AppRole and install the helper.

Later connectors with fixed LAN addresses (Clear NDR, FortiGate, SentinelOne on-premises, and Wazuh if moved)
should use the same mechanism: one nftables set per connector container, filled by this helper.

## Addendum: on-demand deep assessment (5 Dec 2026)

SB wants a deeper AD audit on the dashboard that runs only when started, never on the schedule. It is a
configuration assessment, not a penetration test: it reads more of the directory and reports what a permission or
setting would allow, and how to remove it. Nothing is ever tried.
- Start: Active Directory page, **Run deep assessment** (`connectors.manage` only). The console first shows the
  scope (domain, DCs, what is checked, what is never done), then asks for a fresh authenticator code; each code
  works once. Requests are audited (`ad.deep_assessment_requested`, also failed codes). One run at a time.
- Read, with the same read-only account and connection: owner and DACL (`nTSecurityDescriptor` through the SD
  flags control 0x05, readable by any signed-in user) of the domain object, AdminSDHolder, the Domain Controllers
  OU, the administrator groups, the GPOs linked to the domain or the DC OU, the Certificate Services containers, CAs
  and templates; dSHeuristics; Pre-Windows 2000, DnsAdmins, Schema/Enterprise Admins membership; the presence (not
  the value) of userPassword/unixUserPassword; SPNs.
- Checks (`ad_deep.py`, pure functions): DCSync rights for non-administrators; control of the domain object,
  AdminSDHolder, administrator groups, DC OU and those GPOs; key objects owned by non-administrators; AD CS ESC1,
  ESC2, ESC3, ESC4, ESC9 and control of CA/PKI objects (ESC5/ESC7); anonymous LDAP; Everyone/Anonymous in
  Pre-Windows 2000; readable password attributes; DnsAdmins members; permanent forest administrators; duplicate SPNs.
- Stored as an assessment with `kind = 'deep'` (migration 0015), with the scheduled checks too. The score stays the
  score of the scheduled checks so the trend is comparable; deep findings have their own counts. The page shows
  the report by area and prints it (Print or save as PDF).
- Known limits, shown in the report: deny entries are not subtracted, and paths are one step deep (who, which right,
  which key object). SYSVOL content (TCP 445, approved by SB for later) is not read yet.
