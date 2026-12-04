# Phase 2, module 1: core API and SOC console on VM2

Module 1 adds the application foundation: sign-in with mandatory MFA, the seven roles, the hash-chained
audit log, the core API under `/api/v1/` and the SOC console at `https://cybersentinel.tsh.ae/`.
Phase 1 must be complete (acceptance checks passing) and OpenBao unsealed.

Run every command as root on VM2 (`ssh csadmin@172.16.30.195`, then `sudo -i`).

## Step 30.1: Get the code

```bash
cd /opt/cybersentinel/src
git fetch origin
git checkout phase1-infrastructure && git pull      # after the module 1 pull request is merged
# To try the module before merging instead:
# git checkout -B module1 origin/claude/project-thread-r0hhg7
git log --oneline -1
```

## Step 30.2: Deploy the API and console

```bash
deploy/steps/30-app.sh
```

What it does, in order (about 5 to 10 minutes the first time):

1. Creates the API secret key in `/opt/cybersentinel/secrets/api_secret_key` (once; keep it, it encrypts MFA seeds).
2. Builds the console with the pinned Node image, runs its tests, and installs the files in `/opt/cybersentinel/console`
   (the previous build is kept in `console.old`).
3. Builds the `cybersentinel/api:local` image and starts `cs-api`. Database migrations run automatically at start-up.
4. Re-renders the NGINX configuration (adds `/api/` and the console) and recreates `cs-nginx`.

Expected ending: `[ok] module 1 deployed`. On a first install it also prints a warning that no users exist yet.

## Step 30.3: Create the first Platform Administrator

```bash
docker exec -it cs-api python -m cybersentinel.cli create-admin --username sb --name "SB"
```

It prints a one-time password. Then, from a browser on the LAN or the admin VPN:

1. Open https://cybersentinel.tsh.ae/ and sign in with the username and one-time password.
2. Scan the QR code with an authenticator app (Microsoft Authenticator, Google Authenticator or similar) and enter the code.
3. Choose a new password (12+ characters, three of: lower case, upper case, digits, symbols).

A Platform Administrator sees no incident data by design. If the same person also runs the SOC, add the SOC Lead
role from the host (administrators cannot change their own roles in the console; the change is audited):

```bash
docker exec -it cs-api python -m cybersentinel.cli grant-role --username sb --role soc_lead
```

Replace `sb` with the exact username you sign in with (type it as plain text, no angle brackets or quotes).
Sign out and in again for the new role to apply.

Create every other user from **Administration > Users and roles**. Each new user gets a one-time password shown once;
give it to them over a separate channel.

## Step 30.4: Acceptance checks

```bash
deploy/verify/phase2-m1-checks.sh
```

Expected: `Result: 30 passed, 0 failed`. Paste the output back so the status register can be updated.

## Public threat feeds (CISA KEV and NVD)

The `cs-intel` container fetches the CISA Known Exploited Vulnerabilities catalogue and NVD critical/high CVEs every
60 minutes and stores them in PostgreSQL (`intel.feed_items`). The SOC Overview shows them in the scrolling
**Live threats** ticker and the threat feed panel. If the feed cannot be reached, the ticker says so; nothing is invented.

Egress change (flagged for approval): Squid allows **only** the `cs-intel` container (172.31.20.30) to reach
`www.cisa.gov` and `services.nvd.nist.gov`. Every other container is still refused. The host list is
`deploy/config/squid/intel-feeds.txt`; the feed checks in `phase2-m1-checks.sh` confirm the rule.

If the feed checks fail with "timed out" on a server installed before 4 Dec 2026, re-run step 14 once
(`deploy/steps/14-firewall.sh`). Its earlier console-port rule also dropped the replies to Squid's own outbound
HTTPS connections; the rule now matches only new inbound connections to the published ports.

## Wall display

Click **Wall display** on the Overview (or open `https://cybersentinel.tsh.ae/?wall=1`) to hide the menu and go full
screen with larger text, for a SOC TV. Press Esc or **Exit wall display** to return.

## Updating after a change on the branch

```bash
cd /opt/cybersentinel/src && git pull && deploy/steps/30-app.sh && deploy/verify/phase2-m1-checks.sh
```

## Roles

| Role | Who | Highlights |
| --- | --- | --- |
| Platform Administrator | Provider engineers | Users, connectors, settings, AI providers; no incident data |
| SOC Analyst | Provider analysts | Incidents, hunts, AI investigations, propose responses |
| SOC Lead | Senior analysts | Analyst rights plus approve responses, tune rules, AI routing |
| AI Administrator | Added to an Admin or Lead | AI providers, models, routing |
| Customer Administrator | Customer IT/security lead | Customer users, AI consent, approve responses for their estate |
| Customer Security Analyst | Customer security staff | Investigate, comment, propose responses |
| Customer Viewer / Auditor | Management, auditors | Read dashboards, reports, audit log |

## Security behaviour

- Sessions: 8 hours absolute, 30 minutes idle, cookie is Secure, HttpOnly and SameSite=Strict; only an HMAC of the
  token is stored. Signing in again after MFA issues a new token.
- Five wrong passwords or codes lock the account for 15 minutes. NGINX also limits sign-in attempts to 10 per minute per IP.
- Every sign-in, failure, permission denial and admin change is written to `audit.audit_log`. Rows cannot be updated
  or deleted (database triggers), and each row carries a SHA-256 hash of the previous one. **Administration > Audit log >
  Verify integrity** re-checks the whole chain.
- Changing a user's roles, disabling them, or resetting their password or MFA signs them out everywhere.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| `cs-api did not become healthy` | `docker logs --tail 100 cs-api`. A database error usually means PostgreSQL is down or OpenBao/Postgres not healthy: `docker ps`. |
| Console shows "Cannot reach the server" | `curl -k https://cybersentinel.tsh.ae/api/v1/health` from VM2, then `docker logs cs-nginx`. |
| 429 on sign-in | NGINX sign-in rate limit; wait one minute. |
| User locked out | Another administrator: **Users and roles > Reset password** (also unlocks). |
| Lost authenticator phone | Another administrator: **Reset MFA**; the user enrols again at next sign-in. |
| Only admin lost MFA | `docker exec -it cs-api python -m cybersentinel.cli create-admin --username sb-recovery --name "SB recovery"`, sign in, reset the other account, then disable the recovery account. |
| Roll back the console | `mv /opt/cybersentinel/console /opt/cybersentinel/console.bad && mv /opt/cybersentinel/console.old /opt/cybersentinel/console` |
