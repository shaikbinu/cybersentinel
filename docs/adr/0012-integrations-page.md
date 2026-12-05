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
