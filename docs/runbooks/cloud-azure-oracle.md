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
5. Internet access on the same page: approve `management.azure.com` (and `login.microsoftonline.com` if it is not
   approved yet) with your authentication code.
6. Press Test on the card. It answers with the number of subscriptions it can see. The first check follows within a
   few minutes; after that every 6 hours.

Notes: the secure score and recommendations come with the free tier of Defender for Cloud. Security alerts need a
paid Defender plan on the subscription. Cost figures can be a day behind.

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
