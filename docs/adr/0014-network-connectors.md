# ADR 0014: FortiGate and Clear NDR connectors (module 8, part 1)

Date: 5 Dec 2026. Status: accepted (SB: "go" on module 8, order FortiGate and Clear NDR first).

## Decision

Both devices are read **by API, polled from this server**, not by syslog:
- FortiGate: REST API with a token of a REST API administrator whose profile is read-only and whose trusted host is
  this server. Logs are read from the FortiGate's own log store (disk, memory, or its FortiAnalyzer), every minute,
  per log type with a time filter: `GET /api/v2/log/<source>/<type>/<subtype>`; device status from
  `/api/v2/monitor/system/status`.
- Clear NDR: the Scirius REST API inside Clear NDR, with a user token (`Authorization: Token`):
  `GET /rest/rules/es/alerts_tail/?from_date=<ms>&ordering=@timestamp&page=...`, oldest first from the last alert seen.

Why not syslog: no new listening port on this server, no change to the devices' log settings, one read-only
credential per device that is set and tested on the Integrations page, and the same certificate pinning and firewall
pattern as Wazuh and AD. Trade-off: a FortiGate with memory-only logging keeps a small buffer; the card says where the
logs are read from, and disk or FortiAnalyzer is preferred.

## What is kept

Only security-relevant entries become alerts; the rest stays on the device:
- FortiGate: IPS and DoS detections at or above the chosen severity (blocked ones one step lower), antivirus,
  blocked malicious, phishing and spam sites, failed SSL VPN, administrator and firewall-authentication logins
  (tagged `authentication_failed`, so the existing brute-force and password-spraying correlations use them).
- Clear NDR: Suricata alerts at severity 1 (level 10, high) and 2 (level 7, medium) by default; 3 optional.
- Levels follow the Wazuh scale so the incident policy (ADR 0008) applies unchanged: a single alert opens an incident
  only at level 12+ (an IPS critical or malware that was not blocked); everything else through correlations.
- Suppressions on the Alert noise page now carry the source.

## Guardrails

- Address on the Integrations page, private IPv4 only (optional :port), FortiGate at most 2 (HA), Clear NDR 1.
  Changing it needs an administrator and a fresh MFA code, and is audited (`integration.address_changed`).
- The firewall follows the address: root helper cs-firewall-sync copies it into nftables sets `fgt_targets` and
  `ndr_targets` (ipv4_addr . inet_service); cs-fortigate (172.31.10.22) and cs-ndr (172.31.10.23) may open TCP to
  those pairs only. No internet, no UDP.
- Certificates pinned per address and port; no token is sent before the presented certificate matches.
- Tokens in OpenBao (kv/connectors/fortigate, kv/connectors/clear_ndr); each connector's AppRole reads only its own
  path; the intel worker is denied both.
- GET requests only. Device content is untrusted: strings cleaned and length-limited, payloads dropped.

## SentinelOne (part 2, same PR)

- Cloud console API (`/web/api/v2.1/threats`, `/agents`, `Authorization: ApiToken`), token of a service user with the
  Viewer role. Threats every minute, oldest first (`createdAt__gt`, `sortBy=createdAt`), agents every 15 minutes into
  the endpoints table. Malicious and not mitigated = level 12 (opens an incident); malicious mitigated 10; suspicious
  8 or 6; analyst false positives skipped.
- Container cs-s1 (172.31.20.31) reaches the internet only through Squid, with its own ACL and list
  (`sentinelone-egress.txt`), holding only the console host once an administrator approved it under Internet access
  (same approval as other integrations: MFA, second administrator when there is one). The console address must be
  `https://<name>.sentinelone.net`. The intel worker's list leaves that host out, and the intel worker cannot read the
  token.

## Microsoft 365 / Entra ID (optional)

- Microsoft Graph with an app registration (client credentials), application permissions that only read:
  SecurityAlert.Read.All, IdentityRiskEvent.Read.All, AuditLog.Read.All, Policy.Read.All, Directory.Read.All. Tenant
  and client IDs are settings; the client secret lives in OpenBao (kv/connectors/m365, AppRole cs-m365 only).
- cs-m365 (172.31.20.32) reaches login.microsoftonline.com and graph.microsoft.com only, through Squid with its own
  list (`m365-egress.txt`), filled by cs-egress-sync once an administrator approves the two hosts on the Integrations
  page. The intel worker never gets these hosts.
- Kept as alerts: alerts_v2 security alerts, Entra ID Protection risk detections, failed sign-ins with selected
  error codes (50126, 50034, 50053, 50057, 50055, 53003), and a successful sign-in only when it is suspicious for that
  account. Revised 5 Dec after a shared office address (NAT) made one critical alert per user: successes are judged
  per account, never per address. Every success feeds a baseline (events.m365_signin_seen: account, address,
  country, first and last time, kept 90 days). Critical (12): 5+ failures of the same account within 1 hour, then a
  success from an address new for that account; a success from an address that failed for 5+ accounts within 1 hour
  (spraying); a success with an Entra ID risk detection or from an anonymising service. High (10): a country new for
  the account, after a 7-day learning period. Never an alert: a success from an organisation address (learned when 5+
  accounts signed in from it in 30 days, or on the allow-list on the card). At most one alert per account, address and
  day. Failures from an organisation address are tagged org_address; spraying from it needs 20+ accounts. The alerts
  of the first rule (m365-signin-ok) are lowered to level 3 (m365-signin-old) and incidents made only of them are
  closed as false positives, both audited. Routine sign-in interrupts are not kept. Parts the licence does not cover
  (P1 sign-in logs, P2 risk detections) are skipped and named, the rest runs.
- Posture every six hours (security defaults, Conditional Access, MFA registration, Global Administrators) is kept
  in the connector status, not as alerts, and shown on Identity Security.
- Incidents with sign-ins carry a "verified facts" table (counts, accounts, addresses, countries, failure reasons,
  lockouts, MFA results, one row per sign-in); the AI gets the same facts and may not call it an attack beyond them.
  Identity Security lists every failed sign-in (account, address, country, reason, client, MFA, whether the account
  signed in afterwards), exportable as CSV (audited). Directory sync accounts (Sync_*) are labelled, not counted as
  administrators without MFA.
- Slow attempts (5 Dec, after SB's table showed lockouts from DE/BR/US on one account over hours): correlation
  m365_account reads 24 hours from the database (the incident pass otherwise looks at 2 hours) and opens one incident
  per account per day: medium for failures from 3+ outside addresses or 2+ countries, a smart lockout outside the
  organisation's addresses, or an Entra block of a malicious address (50053 with that reason); high when a flagged
  success follows or for an emergency account; critical when a flagged success is critical. A success from an
  outside address after such attempts is critical without MFA, high with MFA satisfied (status.additionalDetails).
  Also flagged: any sign-in of an emergency (never-use) account (list on the card, default names containing
  emergency or breakglass), a Global Administrator signing in from an outside address, and two countries for one
  account within 2 hours (impossible travel, or a VPN).
- Directory audit log (AuditLog.Read.All, no extra permission): role assignments (Global, Privileged Role and
  Privileged Authentication Administrator critical, other admin roles high), app consent, application permissions,
  new app secrets or service principal credentials, Conditional Access added, changed or deleted, per-user MFA off,
  MFA methods removed or set by an administrator, admin password resets, guest invitations, federation and partner
  changes; user creation, MFA registration and device registration are kept at low levels for context. A posture
  snapshot that is weaker than the previous one (security defaults off, the MFA or legacy-auth policy gone) is a
  critical alert.
- Not yet (needs Office 365 Management APIs > ActivityFeed.Read, host manage.office.com): mailbox inbox rules and
  forwarding, mailbox permissions, SharePoint/OneDrive downloads and sharing.
- User principal names are data, never titles. Correlation cloud_spray: one address against 5+ accounts (high) or
  one account 10+ failures from 3+ addresses (medium) within 30 minutes.
