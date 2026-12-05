# Phase 2: Integrations page

```bash
cd /opt/cybersentinel/src && git fetch origin claude/project-thread-r0hhg7 && git reset --hard FETCH_HEAD \
  && deploy/steps/34-integrations.sh && deploy/steps/30-app.sh && deploy/verify/phase2-integrations-checks.sh
```

- Step 34 asks for an OpenBao administrator login (hidden prompt) and gives the API its own AppRole, allowed to
  write and read connector credentials only. OpenBao must be unsealed.
- Step 30: migration 0012 and the new **Integrations** page.
- The checks ask the Wazuh and feed workers to run a connection test (up to 3 minutes each).

## Using it

Administration > Integrations (platform administrators):

- **On/off**: off stops collection within seconds; collected data stays.
- **Credentials**: type only what changes and press "Save credentials". They are stored in OpenBao and never shown
  again; the connection is tested straight away.
- **Settings**: Wazuh minimum rule level (what is collected).
- **Test connection**: the result appears on the card. If Wazuh presents new certificates, compare the fingerprints
  on the Wazuh server before pressing "Trust these certificates".

Every change is in the audit log. No new egress.
