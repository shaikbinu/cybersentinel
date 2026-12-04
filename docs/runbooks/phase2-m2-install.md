# Phase 2 module 2: Wazuh connector

Module 2 connects the customer's Wazuh (172.16.30.170) to the SOC console, read-only. It needs module 1 deployed
and OpenBao unsealed.

## Step 31.1: Read-only accounts on Wazuh (done 4 Dec 2026)

In the Wazuh dashboard:

1. **Server management > Security > Users**: user `cybersentinel-ro` with the `readonly` role.
2. **Indexer management > Security > Roles**: role `cybersentinel_read` with cluster permission
   `cluster_composite_ops_ro` and index permission `read` on `wazuh-alerts-*` and `wazuh-monitoring-*`.
   **Internal users**: user `cybersentinel_ro`, mapped to that role.

Keep both passwords for the next step. They are never pasted into chat or tickets.

## Step 31.2: Store the credentials in OpenBao

```bash
cd /opt/cybersentinel/src && git pull && deploy/steps/31-wazuh-connect.sh
```

The script:

- checks Wazuh is reachable on 9200 and 55000;
- shows the SHA-256 fingerprints of the Wazuh certificates and asks you to trust them (to compare, run the two
  `openssl` commands it prints on the Wazuh server);
- asks for the two Wazuh accounts (hidden input) and tests them;
- asks for your OpenBao administrator login (for example `tshadmin`);
- stores everything at `kv/connectors/wazuh` and creates the connector's own AppRole.

If the OpenBao administrator password is forgotten, recover it first with 3 of the 5 unseal key custodians
(see "Forgotten OpenBao administrator password" in the phase 1 runbook):

```bash
deploy/steps/18c-openbao-reset-admin.sh
```

Expected ending: `[ok] Wazuh credentials stored. Next: deploy/steps/30-app.sh starts the connector`.

## Step 31.3: Start the connector and check

```bash
deploy/steps/30-app.sh && deploy/verify/phase2-m2-checks.sh
```

Step 30 also re-applies the firewall guard (step 14) with the new rule for the connector. Expected:
`Result: 17 passed, 0 failed`, followed by the agent and alert counts.

## Tuning the alert level

Only alerts at Wazuh rule level 7 and above are copied (the full stream stays in Wazuh). To see the volume per
level in the last hour:

```bash
docker exec cs-wazuh python -m cybersentinel.connectors.wazuh --stats
```

To change it, add `CS_WAZUH_MIN_LEVEL=<n>` to `/etc/cybersentinel/site.env` and re-run step 30.

## Firewall change (flagged)

The nftables guard now lets the connector address 172.31.10.20 leave the edge network to `CS_WAZUH_IP` on TCP
9200 and 55000 only. Every other container still has no route out except through Squid.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Data source "Wazuh" shows Degraded with `PinError` | Wazuh certificates were renewed: re-run step 31, then step 30 |
| `PermissionError ... (401)` | A Wazuh password changed: re-run step 31 |
| Connector logs `OpenBao is sealed` | After a reboot the custodians must unseal OpenBao; the connector resumes by itself |
| No alerts but agents listed | No alerts at level 7+ in the window; check with `--stats` |
