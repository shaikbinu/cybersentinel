# ADR 0013: Active Directory assessment by a read-only LDAPS collector
Status: Accepted (5 Dec 2026)

Context: Module 7 is the flagship read-only Active Directory security assessment. SB wants the domain controllers,
domain and service account entered on the Integrations page, not in chat or on the command line. The assessment
must never change the directory and must work without domain administrator rights.

Decision:
- A dedicated container (cs-ad, 172.31.10.21 on the edge network) runs the collector. The nftables guard (step 14)
  lets it open TCP 636 (LDAPS) and TCP 389 (LDAP with StartTLS) to the domain controllers named in
  `CS_AD_DC_IPS` only; no other host, port, UDP or internet. Deploy step 36 sets that list (one host step, because
  the firewall is root's). The console accepts only addresses on that list, and says to run step 36 otherwise.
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
