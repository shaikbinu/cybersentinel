# Phase 2 module 3: incidents

## Deploy (VM2)

```bash
cd /opt/cybersentinel/src && git fetch origin claude/project-thread-r0hhg7 && git reset --hard FETCH_HEAD \
  && deploy/steps/30-app.sh && deploy/verify/phase2-m3-checks.sh
```

Migration 0006 runs automatically. Expected: all checks pass, then a summary of incidents by status and rule.

## What opens an incident

A Wazuh alert at level 12 or above, or a correlation rule (password spraying, attack chain, spread across hosts).
Suppressed alerts never do. The policy is shown at the top of the console **Incidents** page. See ADR 0008.

To change the level, add `CS_INCIDENT_MIN_LEVEL=<n>` to `/etc/cybersentinel/site.env` and re-run step 30.

## Run the engine by hand

```bash
docker exec cs-api python -m cybersentinel.cli incidents
```

## Working an incident

Console **Incidents**: open one, **Assign to me**, set the status, add notes. Resolved and False positive need a
short resolution note. All changes are in the audit log (`incident.update`, `incident.note`).
