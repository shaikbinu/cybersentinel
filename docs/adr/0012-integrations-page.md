# ADR 0012: Integrations page

Status: accepted, 5 Dec 2026 (requested by SB; built as its own PR before module 7)

## Decision

- **One page for every data source** (`/integrations`, permission `connectors.manage`, platform administrators).
  Each card shows status and last data, an on/off switch, credentials, settings and "Test connection". Sources that
  are not built yet (Clear NDR, FortiGate, SentinelOne, Microsoft 365, syslog devices, Active Directory) are listed
  as "Coming soon" with no controls, so nothing pretends to work.
- **Switch off** stops collection by the owning worker within about 5 seconds; data already collected is kept. The
  worker reports itself healthy while switched off. State lives in `core.integrations` (migration 0012).
- **Credentials** go straight to OpenBao `kv/connectors/<name>` through the API's own AppRole `cs-api` (step 34),
  which may create, update and read `kv/data/connectors/*` only, from the data network only. Empty fields keep the
  stored value. The API returns field names only, never values; the audit log records which fields changed.
- **Connection tests run in the worker that owns the source**, not in the API: the API cannot reach Wazuh (firewall
  by design). The API records a test request; the worker answers within seconds and stores the result. A credential
  change triggers a test and the worker reloads the new credentials.
- **Certificates**: the Wazuh test shows the SHA-256 fingerprints Wazuh presents. If they differ from the pinned
  ones (for example after a Wazuh certificate renewal) an administrator compares them on the Wazuh server and
  presses "Trust these certificates"; this is audited.
- **Fixed by deployment, not editable in the console**: addresses of internal systems (the Wazuh address is
  `CS_WAZUH_IP` in site.env) and egress rules. A console user cannot point a worker at another host or open egress.
- **Audit**: every switch, credential change, setting change, test request and certificate trust is an audit event
  (`integration.*`) with the user and IP.

## Consequences

- Each future connector (modules 7 and 8) adds a catalogue entry, answers tests and honours the switch; it gets
  credentials from the console instead of a per-connector deploy step.
- Step 31 (Wazuh credentials by shell prompt) still works; both write the same OpenBao path.

## Extension (5 Dec 2026, SB): add, edit, remove; outside services; indicator lookups

- **Templates**: "Add integration" offers VirusTotal, AlienVault OTX, AbuseIPDB, abuse.ch (ThreatFox, MalwareBazaar,
  URLhaus) and a generic indicator feed by HTTPS URL (one per line or a CSV column; several may be added). Syslog
  devices, FortiGate, SentinelOne, Microsoft 365, Clear NDR and Active Directory are listed as coming soon until their
  collectors exist. Every integration, built-in feeds included, can be edited (settings, fetch interval, API key) and
  tested; added ones can be removed, which deletes the OpenBao secret (all versions) and the indicators they
  imported. Built-in sources can only be switched off. Migration 0013.
- **Egress stays a server decision**: each template has fixed hostnames; a feed URL must be https on port 443 with a
  public host name. Adding one only records a request in `core.egress_hosts`. Step 35 lists waiting hosts and an
  administrator types `yes` on the server; approved hosts go to `integration-egress.txt` (server only, not in the
  repository) which Squid allows for the intel worker's address only. The API never writes proxy configuration and
  nothing runs privileged in the background. Approvals and refusals are audited.
- **Indicator lookups**: an analyst (`incidents.write`) clicks "Look up" on an incident's IP address or file hash.
  Only the indicator value is sent; internal and reserved addresses, single-label names, internal suffixes and the
  organisation's domains (`CS_INTERNAL_DOMAINS`, default the parent domain of `CS_FQDN`) are refused before
  anything is queued. The intel worker performs the lookup within the per-minute and per-day limits set per service
  (free-plan limits by default), caches results for 24 hours (`intel.lookups`) and audits each request. Automatic
  lookups of new incidents' public source addresses are available per service and off by default.
- **Credentials**: the intel worker gets its own AppRole `cs-intel` (step 34), which reads `kv/connectors/*` but is
  denied the Wazuh path; the API's role may also delete metadata under `kv/metadata/connectors/*`.
- **Credentials set at deployment** (Wazuh, step 31) are shown as "Set at deployment" once the worker has loaded them
  (field names only).
- **Reputation verdict** (SB, 5 Dec): when every service has answered for an indicator, the related open incidents
  get a timeline note ("Reputation: X is malicious per VirusTotal, AbuseIPDB (2 of 3 sources)"). When two or more
  services call it malicious, the severity is raised to at least high (audited, `incident.severity_raised`). It is
  never lowered, and nothing is closed, contained or blocked automatically.

## Change (5 Dec 2026, SB decision): approve internet access on the dashboard

SB decided that egress approval belongs on the Integrations page, not only on the server. Guardrails:

- Only administrators (`connectors.manage`). Approving needs a fresh MFA code (replay-protected). When more than
  one administrator exists, a destination must be approved by a different administrator than the one who requested
  it. Refusing or revoking needs no code.
- Only public host names (https, port 443): never IP addresses, internal or reserved names, or the organisation's
  own domains; at most 25 approved hosts.
- The API only changes `core.egress_hosts`. A root-owned host helper (`cs-egress-sync`, systemd timer every minute,
  installed by step 30) reads the approved list, re-validates every name and the cap, and only then rewrites the
  allowlist and reloads Squid. The list is used by one Squid rule: the intel worker's address.
- Every approval, failed MFA attempt, refusal and revocation is in the audit log. Step 35 remains as the
  command-line alternative.

Risk accepted: someone with an administrator account and its MFA device (or, with a second administrator, two
accounts) can let the intel worker reach up to 25 public host names. Other containers, IP addresses and internal
names stay unreachable.

## Vulnerability feeds

CISA KEV and NVD are editable (each on or off, NVD severities and look-back days, fetch interval). "Advisory feed
(URL)" adds any RSS or Atom advisory feed (vendor PSIRT, CERT); CVE numbers are picked out and items appear on the
Threat Intelligence page. XML with a DOCTYPE or entities is refused.
