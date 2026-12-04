# ADR 0007: Wazuh connector reads recent alerts into PostgreSQL, with pinned certificates
Status: Accepted (4 Dec 2026)

Context: The customer's Wazuh 4.14 indexer holds about 570 million alerts in 800 shards. Cyber Sentinel must
read it without load spikes, without write access, and without storing Wazuh passwords outside OpenBao.
Wazuh uses self-signed certificates.

Decision:
- A dedicated container (cs-wazuh) polls the indexer every 30 s for alerts at rule level 7 or above (configurable,
  CS_WAZUH_MIN_LEVEL), searching only the daily indices in the window, starting one hour back on first run.
  It never backfills the full history. Normalised alerts go to `events.alerts` (90-day retention); the full
  stream stays in Wazuh. Agents come from the manager API every 5 minutes into `assets.endpoints`.
- Both Wazuh accounts are read-only. Credentials live only in OpenBao (`kv/connectors/wazuh`), stored by
  step 31 from hidden prompts. The connector logs in with its own AppRole, bound to the data network, that
  can read only that secret, and keeps the credentials in memory.
- Trust in Wazuh's certificates is by SHA-256 fingerprint, recorded by step 31 after the operator confirms
  it (trust on first use, comparable with `openssl x509 ... | sha256sum` on the Wazuh server).
- The nftables guard lets only the connector's fixed address (172.31.10.20) leave the edge network towards
  Wazuh, and only on 9200 and 55000.

Consequences: The SOC overview shows real alerts, endpoints and trends with module 2. PostgreSQL holds the
analyst-relevant alert subset; module 3 adds the NATS pipeline, correlation into incidents and OpenSearch for
search. If Wazuh certificates are renewed, step 31 must be re-run (the connector reports a pin error).

## Addendum: alert noise control (4 Dec 2026)

After the first day of real data, agent queue alerts (rules 202/203/204) from the Clear NDR host and a few
repetitive rules dominated the stream. Decisions:

- Keep the copy threshold at level 7. Raising it to 8 would silently drop every legitimate level 7 alert
  (for example some authentication and integrity events); an explicit, visible suppression is safer.
- Suppression is applied at query time (`core.alert_suppressions`, `cybersentinel/noise.py`). Alerts are still
  stored and counted, a change applies to past alerts immediately, and removing a suppression brings them back.
- Rules 202/203/204 are seeded as category `agent_health` and shown on the Agent health list, not in the SOC
  stream. Adds and removals need `detections.manage` and are audited.
- Policy agreed with SB on 4 Dec 2026: the SOC stream shows only alerts that are likely malicious, security-relevant
  or need an administrator. Routine operational errors (60602, 61110) go to an "operational" category and host
  health (5108) joins agent health. A protection rule overrides every suppression: MITRE-tagged alerts and the
  protected rule groups (`CS_NOISE_PROTECTED_GROUPS`) are always shown.
