# Phase 2, module 8: FortiGate, Clear NDR and SentinelOne

## 1. On the FortiGate (once)

System, Administrators, Create New, **REST API Admin**:
- Administrator profile: a new profile with **Read** on Log & Report and System, None elsewhere.
- Trusted hosts: this server only (172.16.30.195/32).
- Save, then copy the token shown (it is shown once). Do not paste it in chat: it goes into the console in step 4.
Check under Log & Report, Log Settings where logs are kept (disk, memory or FortiAnalyzer).

## 2. On Clear NDR (once)

Create a user that can only view events (or use an existing read-only user), sign in as that user, account menu (top
right), Account settings, **Edit token**, Regenerate, copy the token.

## 2b. In SentinelOne (once)

Settings, Users, Service Users, Create New: role **Viewer**, scope Account (or the Site to watch), expiry as your
policy allows. Copy the token (shown once) and note the expiry date.

## 3. Deploy step 37 (once, on VM2 as root)

```bash
cd /opt/cybersentinel/src && git pull && deploy/steps/37-network.sh
```
It asks for an OpenBao administrator login (AppRoles cs-fortigate and cs-ndr), rebuilds the application and updates
the firewall. No new listening port; the two connectors can reach nothing until addresses are set in the console.

## 4. Console: Integrations, FortiGate and Clear NDR, Edit

1. Address: FortiGate management IP (with :port if the admin HTTPS port is not 443), Clear NDR `172.16.30.169`.
   Save: the console asks for your authentication code. Within a minute the card shows the firewall line.
2. Test connection: it shows the certificate fingerprint. Compare it with the device (FortiGate: System, Certificates,
   the admin certificate; Clear NDR: the browser's certificate viewer), then **Trust these certificates**.
3. API token: paste it and save. The test runs again and should say "Connected ... read-only".
4. FortiGate options: VDOM (root), log source, lowest IPS severity. Clear NDR: lowest severity.

SentinelOne: Integrations, SentinelOne, Edit: console address (https://<name>.sentinelone.net), Save. Then
Integrations, Internet access: approve that host (authentication code). Then the API token, Save, Test.

## 4b. Microsoft 365 / Entra ID (optional)

1. Entra admin center, App registrations, New registration: name "Cyber Sentinel (read-only)", single tenant, no
   redirect URI. Copy the Application (client) ID and the Directory (tenant) ID.
2. API permissions, Add, Microsoft Graph, Application permissions: SecurityAlert.Read.All, IdentityRiskEvent.Read.All,
   AuditLog.Read.All, Policy.Read.All, Directory.Read.All. Then Grant admin consent.
3. Certificates & secrets, New client secret (12 or 24 months): copy the Value. Note the expiry date.
4. VM2: `deploy/steps/38-m365.sh` (asks for an OpenBao administrator login).
5. Console, Integrations, Microsoft 365 / Entra ID: tenant ID and application ID, Save; Internet access: approve
   login.microsoftonline.com and graph.microsoft.com (MFA); then the client secret; Test.
6. `deploy/verify/phase2-m365-checks.sh`.

## 5. Checks

```bash
deploy/verify/phase2-m8-checks.sh
```
The last four checks (tests passed, collecting) pass after step 4.
