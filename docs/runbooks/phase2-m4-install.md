# Phase 2 module 4: threat intelligence and MISP

## 1. Indicator feeds and console (VM2)

```bash
cd /opt/cybersentinel/src && git fetch origin claude/project-thread-r0hhg7 && git reset --hard FETCH_HEAD \
  && deploy/steps/30-app.sh
```

Migration 0007 runs automatically. Step 30 now also fetches abuse.ch Feodo Tracker and Spamhaus DROP.

## 2. MISP

```bash
deploy/steps/32-misp.sh && deploy/verify/phase2-m4-checks.sh
```

The first start initialises MISP's database (a few minutes). At the end the script prints the MISP sign-in
e-mail and a first password **on the terminal only**: open `https://<console address>:8443`, sign in, change the
password. Do not paste it anywhere.

CIRCL OSINT is enabled and fetched by MISP in the background; the platform pulls IDS-flagged indicators from MISP
every hour (`docker exec cs-intel python -m cybersentinel.feeds --once` to pull now).

## Backups

Re-run step 22 once after step 32: the nightly job then also dumps MISP's database (`mariadb-dump`, consistent)
and keeps MISP's configuration, files and GnuPG keys in the restic snapshot. Restore: load
`/data/cybersentinel/misp-backup/misp.sql.gz` into `cs-misp-db` and copy the three folders back.

## Firewall and egress changes (flagged, approved by SB 4 Dec 2026)

- Squid: cs-intel may also reach `feodotracker.abuse.ch` and `www.spamhaus.org`; misp-core may reach `www.circl.lu`
  only.
- Port 8443 (MISP web) is published by the edge NGINX and allowed from the user networks only.

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| `cs-misp-core did not become healthy` | First start still running: `docker logs -f cs-misp-core`, then re-run step 32 |
| Feed status "MISP" error | `docker logs cs-intel`; the API key is `secrets/misp_api_key` (same in MISP and the worker) |
| `cs-misp-web did not become healthy`, log shows `cannot create directory '/etc/nginx/conf.d/include'` | Fixed in this module (writable tmpfs for the nginx user); pull the branch and re-run step 32. The "SSL certificate is NOT present" notice is expected: the edge NGINX terminates TLS |
| CIRCL feed not fetched | `docker logs cs-squid | grep circl` (must show 200, not 403) |
