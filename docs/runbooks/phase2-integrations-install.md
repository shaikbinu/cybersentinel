# Phase 2: Integrations page

```bash
cd /opt/cybersentinel/src && git fetch origin claude/project-thread-r0hhg7 && git reset --hard FETCH_HEAD \
  && deploy/steps/34-integrations.sh && deploy/steps/30-app.sh && deploy/verify/phase2-integrations-checks.sh
```

- Step 34 asks for an OpenBao administrator login (hidden prompt) and gives the API and the intel worker their own
  AppRoles (connector credentials only; the intel worker can never read the Wazuh credentials). OpenBao must be
  unsealed. Re-run it when updating from the first version of this page: it updates the policies.
- Step 30: migrations 0012 and 0013 and the **Integrations** page with "Add integration".
- The checks ask the Wazuh and feed workers to run a connection test (up to 3 minutes each).

## Using it

Administration > Integrations (platform administrators):

- **On/off**: off stops collection within seconds; collected data stays.
- **Credentials**: type only what changes and press "Save credentials". They are stored in OpenBao and never shown
  again; the connection is tested straight away.
- **Settings**: Wazuh minimum rule level (what is collected).
- **Test connection**: the result appears on the card. If Wazuh presents new certificates, compare the fingerprints
  on the Wazuh server before pressing "Trust these certificates".

- **Add integration**: VirusTotal, AlienVault OTX, AbuseIPDB, abuse.ch, or any indicator feed by HTTPS URL.
  Edit, test or remove it on its card. Removing deletes its stored key and the indicators it imported.

## Approving internet access

A new service only requests its internet destination. Approve it at the top of the Integrations page under
**Internet access** (fresh authentication code; a second administrator approves when there is one). It takes effect
within a minute (cs-egress-sync timer). The command-line alternative on VM2:

```bash
sudo /opt/cybersentinel/src/deploy/steps/35-egress.sh            # yes / no for each waiting host
sudo /opt/cybersentinel/src/deploy/steps/35-egress.sh --list
sudo /opt/cybersentinel/src/deploy/steps/35-egress.sh --revoke www.virustotal.com
```

Approved hosts are reachable by the intel worker only. Each decision is in the audit log.

## Indicator lookups

Incidents show an **Indicators** panel (public source addresses and file hashes from the alerts). "Look up" sends
only the indicator to the services switched on for lookups. Results are kept for 24 hours; each service has
per-minute and per-day limits on its card. Internal addresses and the organisation's own domains are never sent.

Every change is in the audit log.
