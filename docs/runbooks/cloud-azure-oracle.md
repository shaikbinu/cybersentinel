# Cloud: Microsoft Azure and Oracle Cloud

Both clouds are read with a read-only identity that you create in your own cloud account. Cyber Sentinel never
creates, changes or deletes anything there. Each cloud is added on the Integrations page (Add integration, group
"Cloud security") and shows on its own page under Cloud in the menu.

What each page shows: the security score, open security recommendations, which protection is switched on, active
security alerts, cost by service for this and last month, and the provider's own saving recommendations. Active
alerts and high-severity recommendations also appear as findings on the Alerts page.

No new container and no firewall change is needed: the checks run in the existing intel worker, through the egress
proxy, to the hosts you approve under Internet access on the Integrations page.

Status: built from the providers' API documentation and tested against recorded answers only. It has not yet run
against a live subscription or tenancy; expect small fixes on first use. A part that cannot be read is named on the
page ("Not read in the last check") and does not stop the rest.

## Microsoft Azure

1. Entra admin center, App registrations: use the app already registered for Microsoft 365, or register a new one
   (single tenant, no redirect URI). Note the Tenant ID and the Application (client) ID.
2. The app, Certificates & secrets, New client secret. Copy the Value (shown once). Use a separate secret for this
   card and note when it expires.
3. Azure portal, Subscriptions, the subscription, Access control (IAM), Add role assignment. Give the app these three
   built-in roles (all read-only). Repeat per subscription, or assign once on a management group above them:
   - Reader
   - Security Reader
   - Cost Management Reader
4. Cyber Sentinel, Integrations, Add integration, Microsoft Azure: enter the Tenant ID, the client ID and the
   client secret. Leave "Subscription IDs" empty to read every subscription the app can see.
5. Internet access on the same page: approve `management.azure.com` and `graph.microsoft.com` (and
   `login.microsoftonline.com` if it is not approved yet) with your authentication code.
6. Press Test on the card. It answers with the number of subscriptions it can see. The first check follows within a
   few minutes; after that every 6 hours.

Notes: the secure score and recommendations come with the free tier of Defender for Cloud. Security alerts need a
paid Defender plan on the subscription. Cost figures can be a day behind.

### Checks that need no paid Defender plan

The same Reader role covers four checks that Cyber Sentinel makes itself, so they work on a subscription where
every Defender plan is off:

| Check | What it reads | What it reports |
| --- | --- | --- |
| Open to the internet | Network security groups, network cards and public addresses | Machines with a public address that any internet address can reach on a management or database port (SSH, RDP, WinRM, SQL and others). Rules are evaluated as Azure does: the lowest priority number decides, and a subnet group and a network card group must both allow. |
| Changes and activity | The subscription's activity log, last 48 hours | Access granted, firewall rules changed, logging or protection removed, commands run on machines, export links for disks, deletions, and a caller refused ten times or more. |
| Policy and compliance | Azure Policy and the regulatory compliance standards | Resources that do not comply, per policy assignment, and passed and failed controls per standard. |
| Sign-in attacks (optional) | Entra ID sign-in failures, last 24 hours | Password guessing against one account, one address trying many accounts (password spray), and a right password entered after several wrong ones that only MFA stopped. |

Sign-in attacks are optional and need two things in the tenant of the subscription:

1. Entra admin center, App registrations, the app, API permissions, Add a permission, Microsoft Graph, Application
   permissions: `AuditLog.Read.All`. Then Grant admin consent.
2. Entra ID P1 or P2 in that tenant (Microsoft does not give sign-in logs to the API without it).
3. Internet access on the Integrations page: approve `graph.microsoft.com` for this integration.

Without them the page says "Not switched on" in that panel and everything else still works.

Limits to know: the network check looks at network security groups only. It does not see Azure Firewall, a
third-party firewall appliance in front of the machines, or the firewall inside the operating system, so a machine it
lists can still be protected by one of those, and platform services (storage accounts, databases with their own
firewall) are covered by the Defender for Cloud recommendations instead. Password guessing against a machine's own
RDP or SSH service is not visible from Azure: it shows in that machine's logs, which reach Cyber Sentinel when the
Wazuh agent is installed on it.

## Oracle Cloud (OCI)

1. Oracle Cloud console, Identity & Security, Domains, your domain: create a user for this (for example
   `cybersentinel-reader`) and a group (for example `CyberSentinelReaders`), and add the user to the group.
2. Identity & Security, Policies, in the root compartment, create a policy with these statements (all read-only):

   ```
   Allow group CyberSentinelReaders to inspect tenancies in tenancy
   Allow group CyberSentinelReaders to read cloud-guard-family in tenancy
   Allow group CyberSentinelReaders to read usage-report in tenancy
   Allow group CyberSentinelReaders to read optimizer-api-family in tenancy
   ```

   If the group is in a non-default identity domain, write it as `'DomainName'/'CyberSentinelReaders'`.
3. The user, API keys, Add API key, Generate API key pair. Download the private key (no passphrase) and note the
   fingerprint shown after adding it.
4. Note the Tenancy OCID (profile menu, Tenancy), the User OCID and the home region identifier (for example
   `me-dubai-1`).
5. Identity & Security, Cloud Guard: enable it if it is not yet (it is free), choose a reporting region and add the
   root compartment as a target. If the reporting region is not the home region, enter it on the card.
6. Cyber Sentinel, Integrations, Add integration, Oracle Cloud (OCI): enter the two OCIDs, the fingerprint, the
   region, and paste the whole private key file into "API private key" (the line breaks are rebuilt; the key is kept
   in OpenBao only).
7. Internet access: approve the four hosts of your region (`identity`, `cloudguard-cp-api`, `usageapi` and
   `optimizer`, each ending in `.<region>.oci.oraclecloud.com`).
8. Press Test on the card. It answers with the tenancy name.

Note: OCI rejects requests whose date is more than five minutes off. The server must keep its clock in sync (NTP).

## Finding codes

| Code | Meaning | Severity |
| --- | --- | --- |
| AZ-01 / OC-01 | An active cloud security alert (one finding per alert) | the alert's own |
| AZ-02 / OC-02 | High-severity security recommendations are open | medium |
| AZ-03 | Defender for Cloud plans switched off | low |
| OC-03 | Cloud Guard is not enabled | medium |
| AZ-04 | A machine can be reached from the internet on a management or database port (one finding per machine) | high |
| AZ-05 | A security-relevant change in the activity log of the last 48 hours (one finding per kind of change) | high or medium |
| AZ-06 | Resources do not comply with the assigned Azure policies | low |
| AZ-07 | Password guessing, password spray, or a guessed password stopped by MFA (one finding per attack) | high or medium |
