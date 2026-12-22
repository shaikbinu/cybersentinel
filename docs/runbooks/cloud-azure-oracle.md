# Cloud: Microsoft Azure, Amazon Web Services, Google Cloud and Oracle Cloud

Every cloud is read with a read-only identity that you create in your own cloud account. Cyber Sentinel never
creates, changes or deletes anything there. Each cloud is added on the Integrations page (Add integration, group
"Cloud security") and shows on its own page under Cloud in the menu.

What each page shows: the security score, open security recommendations, which protection is switched on, active
security alerts, machines open to the internet, security-relevant changes, sign-in attacks, compliance standards,
cost by service for this and last month, and the provider's own saving recommendations. Active alerts, exposed
machines, risky changes, sign-in attacks and high-severity recommendations also appear as findings on the Alerts
page.

What each cloud offers differs. When a cloud does not offer a part to your account (a paid plan, an enrolment or a
setting is missing), the page says why in that part's own panel ("Not available: ...") and does not report it as a
failure. "Not read in the last check" is kept for real failures: a missing permission, a rate limit, an error.

| Part | Azure | AWS | Google Cloud | Oracle Cloud |
| --- | --- | --- | --- | --- |
| Score | Defender for Cloud secure score | Security Hub controls passed | none in the API | Cloud Guard |
| Recommendations | Defender for Cloud | Security Hub failed controls | Security Command Center findings | Cloud Guard problems |
| Alerts | Defender plans (paid) | GuardDuty (paid) | Security Command Center threats (Premium) | Cloud Guard |
| Open to the internet | network security groups | security groups | VPC firewall rules | not yet |
| Changes and activity | activity log | CloudTrail event history | admin activity audit logs | not yet |
| Sign-in attacks | Entra ID sign-in logs (optional) | console sign-in failures in CloudTrail | not in the project (Google Workspace) | not yet |
| Compliance standards | regulatory compliance (paid Defender plan) | Security Hub standards | standards named on the findings | not yet |
| Cost | Cost Management | Cost Explorer (0.01 USD per request) | billing export in BigQuery | Usage API |
| Savings | Azure Advisor | Cost Optimization Hub | Recommender | Cloud Advisor |

No new container and no firewall change is needed: the checks run in the existing intel worker, through the egress
proxy, to the hosts you approve under Internet access on the Integrations page.

Status: Microsoft Azure runs against a live subscription. Amazon Web Services, Google Cloud and Oracle Cloud are
built from the providers' API documentation and tested against recorded answers only: they have not yet run against
a live account, so expect small fixes on first use. A part that cannot be read is named on the page ("Not read in
the last check") and does not stop the rest.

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

Notes: the secure score and recommendations come with the free tier of Defender for Cloud. Security alerts and
regulatory compliance need a paid Defender plan on the subscription; without one the compliance panel says so and
nothing is reported as failed. Cost figures can be a day behind.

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

## Amazon Web Services

One card reads one AWS account. Add the card again for a second account.

1. AWS console, IAM, Users, Create user (for example `cybersentinel-reader`). Do not give it console access.
2. Attach two AWS-managed policies directly to the user, both read-only:
   - `SecurityAudit`
   - `AWSBillingReadOnlyAccess`
3. The user, Security credentials, Create access key, "Third-party service". Copy the Access key ID and the Secret
   access key (shown once).
4. Cyber Sentinel, Integrations, Add integration, Amazon Web Services: enter the access key ID, the home region (the
   region where Security Hub collects its findings and most resources run, for example `me-central-1`) and, if you
   use more, up to three further regions. Then enter the secret access key under credentials.
5. Internet access on the same page: approve the hosts listed for the card. They are the AWS API hosts of your
   regions only: `sts`, `securityhub`, `cloudtrail`, `guardduty` and `ec2` of the regions, `iam.amazonaws.com`, and
   `cloudtrail`, `ce` and `cost-optimization-hub` in `us-east-1` (where AWS keeps the global services).
6. Press Test on the card. It answers with the account number and the user name.

What needs switching on in AWS, and what works without:

| Part | Needs | Cost |
| --- | --- | --- |
| Open to the internet, changes and activity, console sign-in attacks, root user MFA and access keys, password policy, CloudTrail trail | nothing: EC2, IAM and the CloudTrail event history (90 days) are always there | free |
| Recommendations, score, compliance standards | Security Hub enabled in the home region, with the standards you want (AWS Foundational Security Best Practices, CIS, PCI DSS, NIST) | paid per check |
| Alerts (SSH and RDP brute force, malware, stolen keys) | GuardDuty enabled in each region | paid per event volume |
| Cost | Cost Explorer launched once (Billing and Cost Management) | 0.01 USD per request, about 1.50 USD a month; switch "Read cost" off on the card to avoid it |
| Savings | Cost Optimization Hub enrolled once (Billing and Cost Management) | free |

Notes: AWS rejects requests whose date is more than a few minutes off, so the server must keep its clock in sync.
Console sign-in events of the root user and of IAM users are recorded in `us-east-1` or in the region of the sign-in
address; the check reads both the home region and `us-east-1`. Sign-ins through IAM Identity Center are not in these
events. The network check looks at security groups only: it does not see network ACLs, AWS Network Firewall or a
firewall inside the machine.

## Google Cloud

One card reads up to ten projects with one service account.

1. Google Cloud console, IAM & Admin, Service Accounts, Create service account (for example
   `cybersentinel-reader`) in one of your projects.
2. Give the service account these roles, all read-only. IAM & Admin, IAM, Grant access, on each project to check
   (or once on the folder or organization above them):
   - Compute Viewer
   - Logs Viewer
   - Recommender Viewer (`roles/recommender.viewer`)
   - Security Center Findings Viewer. If Security Command Center is activated for the whole organization, grant
     this one on the organization and enter the organization ID on the card.
3. APIs & Services, Enable APIs, in each project: Compute Engine API, Cloud Logging API, Recommender API, Cloud
   Resource Manager API and Security Command Center API.
4. The service account, Keys, Add key, Create new key, JSON. A file downloads.
5. Cyber Sentinel, Integrations, Add integration, Google Cloud: enter the project IDs (comma-separated; empty means
   the service account's own project). Under credentials paste the whole content of the JSON file into "Service
   account key". Only the account's email, its project and the private key are kept, in OpenBao. Delete the
   downloaded file afterwards.
6. Internet access: approve the seven `googleapis.com` hosts listed for the card.
7. Press Test on the card. It answers with the service account and the projects.

Cost is optional, because Google has no cost API: it is read from the billing export.

1. Billing, Billing export, BigQuery export: enable "Standard usage cost" into a dataset. Data appears within a day
   and is not backfilled.
2. Give the service account BigQuery Job User on the project that holds the dataset and BigQuery Data Viewer on the
   dataset.
3. Enter the table on the card as `project.dataset.table` (the table is named `gcp_billing_export_v1_` followed by
   the billing account ID).

Notes: Security Command Center's free Standard tier gives misconfiguration findings; threat findings such as SSH
brute force need the Premium tier. Google Cloud has no overall security score in its API, and user sign-ins are
recorded in Google Workspace, not in the project, so the page shows neither. Compliance standards are the ones each
finding names (CIS, PCI DSS, NIST, ISO 27001), with the number of failing controls; Google does not report passed
controls through this API. The network check evaluates VPC firewall rules the way Google does (priority, deny
before allow, target tags and service accounts); it does not see hierarchical firewall policies or a firewall
inside the machine.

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

The codes start with the cloud: AZ (Azure), AW (Amazon Web Services), GC (Google Cloud), OC (Oracle Cloud).

| Code | Meaning | Severity |
| --- | --- | --- |
| AZ-01 / AW-01 / GC-01 / OC-01 | An active cloud security alert (one finding per alert) | the alert's own |
| AZ-02 / AW-02 / GC-02 / OC-02 | High-severity security recommendations are open | medium |
| AZ-03 | Defender for Cloud plans switched off | low |
| AW-03 | Basic protection is off: GuardDuty, Security Hub, root user MFA, a root access key exists, password policy, CloudTrail in all regions | medium |
| GC-03 | Security Command Center is not active for the projects | medium |
| OC-03 | Cloud Guard is not enabled | medium |
| AZ-04 / AW-04 / GC-04 | A machine can be reached from the internet on a management or database port (one finding per machine) | high |
| AZ-05 / AW-05 / GC-05 | A security-relevant change in the last 48 hours (one finding per kind of change) | high or medium |
| AZ-06 | Resources do not comply with the assigned Azure policies | low |
| AZ-07 / AW-07 | Password guessing, password spray, or a guessed password stopped by MFA (one finding per attack) | high or medium |
