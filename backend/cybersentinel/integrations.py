# ruff: noqa: E501  (catalogue text)
"""Integrations: the catalogue shown on the Integrations page and the switches the workers obey.

Each integration has an on/off switch (off stops collection, keeps the data already collected), non-secret
settings, credentials kept in OpenBao only (kv/connectors/<name>; the console never shows them back), and a
"Test connection" request that the worker owning the integration answers within seconds. Workers call
`enabled()`, `take_test()` and `report_test()`; the API changes the rows (audited).
"""

import re
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .db import scope_of
from .models import AdAssessment, ConnectorStatus, Customer, EgressHost, FeedStatus, Integration, Lookup


@dataclass(frozen=True)
class Field:
    key: str
    label: str
    secret: bool = False
    kind: str = "text"          # text | password | int | bool | select | url
    required: bool = True
    help: str = ""
    min: int | None = None
    max: int | None = None
    vault: bool | None = None   # stored in OpenBao; default: secret fields only
    default: str | int | None = None
    options: tuple[str, ...] = ()

    @property
    def in_vault(self) -> bool:
        return self.secret if self.vault is None else self.vault


@dataclass(frozen=True)
class Kind:
    name: str
    label: str
    category: str
    about: str
    available: bool                      # implemented in this release
    fields: tuple[Field, ...] = ()
    status_sources: tuple[str, ...] = ()  # feed_status sources, else connector_status[name]
    worker: str = ""                      # container that answers tests
    planned: str = ""                     # when not available yet
    notes: tuple[str, ...] = field(default=())
    addable: bool = False                 # a template on "Add integration" (removable), not built in
    multiple: bool = False                # may be added more than once (generic feeds)
    hosts: tuple[str, ...] = ()           # fixed internet destinations (egress approval on the server)
    lookup_kinds: tuple[str, ...] = ()    # indicator kinds this service can look up
    feed: bool = False                    # can import indicators on a schedule
    opt_in: bool = False                  # off until an administrator switches it on (sends data to a provider)

    @property
    def shared(self) -> bool:
        """One for all customers (SHARED below); every other kind belongs to one customer."""
        return self.name in SHARED


def _interval(default: int, help: str = "") -> Field:
    return Field("interval_minutes", "Fetch every (minutes)", kind="int", required=False, min=15, max=10080,
                 default=default, help=help)


_LOOKUP_FIELDS = (
    Field("lookups", "Use for indicator lookups", kind="bool", required=False, default=1,
          help="Analysts can look up an IP, domain or file hash from an incident. Only the indicator is sent."),
    Field("auto_lookup", "Look up new incidents automatically", kind="bool", required=False, default=0,
          help="Public IP addresses of new incidents are looked up without a click, within the limits below."),
    Field("auto_lookup_high", "Look up high and critical incidents automatically", kind="bool", required=False,
          default=1, help="Every public IP address and file hash in open high and critical incidents (at most 5 per "
                          "incident) is looked up without a click, within the limits below. Only the indicator is sent."),
)


def _limits(per_minute: int, per_day: int) -> tuple[Field, ...]:
    return (Field("per_minute", "Lookups per minute", kind="int", required=False, min=1, max=1000, default=per_minute),
            Field("per_day", "Lookups per day", kind="int", required=False, min=1, max=1000000, default=per_day,
                  help="Match your plan with the service; the free plan's limits are the default."))


_CHANNEL_FIELDS = (
    Field("min_severity", "Lowest severity sent", kind="select", required=False, default="high",
          options=("critical", "high", "medium")),
    Field("new_incidents", "Send new incidents", kind="bool", required=False, default=1),
    Field("escalations", "Send escalations", kind="bool", required=False, default=1,
          help="Incidents nobody picked up within the escalation timers (Incidents page)."),
    Field("platform", "Send platform problems", kind="bool", required=False, default=1,
          help="Cyber Sentinel itself going blind: OpenBao sealed, a data source silent, agents that stopped "
               "reporting, and when each is resolved."),
    Field("content", "Message content", kind="select", required=False, default="title",
          options=("title", "minimal"),
          help="title = severity, number, incident title, asset and rule code; minimal = severity, number and "
               "a link only."),
)
_CHANNEL_NOTES = (
    "Sent: severity, incident number, status, owner and a link to the console (with 'title' also the incident "
    "title, asset name and rule code). Never alert logs or evidence; nothing can be done from the message.",
    "Only incidents that appear after the channel is added are sent, never the backlog.",
)

_NOT_SENT = "Only the indicator itself is sent (an IP address, domain or file hash): never logs, host names or user names."

CATALOGUE: tuple[Kind, ...] = (
    Kind("wazuh", "Wazuh", "Endpoint and SIEM", "Alerts and agents from the Wazuh indexer and manager API, read-only.",
         True, (
             Field("indexer_user", "Indexer user (read-only)", vault=True),
             Field("indexer_password", "Indexer password", secret=True, kind="password"),
             Field("api_user", "Manager API user (read-only)", vault=True),
             Field("api_password", "Manager API password", secret=True, kind="password"),
             Field("address", "Wazuh server address", required=False,
                   help="Only for a client with its own Wazuh server: its private IP address (indexer on port 9200, manager API on 55000). Leave empty to use the Wazuh fixed at deployment."),
             Field("min_level", "Lowest alert level copied", kind="int", required=False, min=3, max=15,
                   help="Default 7. Noisy rules are better suppressed on the Alert noise page than cut here."),
         ), worker="cs-wazuh",
         notes=("The first Wazuh address is fixed at deployment; the firewall lets only the connector reach a Wazuh server.",
                "Certificates are pinned: a test shows the certificates Wazuh presents, and an administrator trusts them.")),
    Kind("misp", "MISP", "Threat intelligence", "IDS-flagged indicators from the MISP on this server.", True,
         (_interval(60),), status_sources=("misp",), worker="cs-intel",
         notes=("MISP runs on this server; its API key is created at deployment.",)),
    Kind("indicator_feeds", "Known-bad address lists", "Threat intelligence",
         "abuse.ch Feodo Tracker and Spamhaus DROP through the egress proxy.", True,
         (_interval(60),), status_sources=("feodo", "spamhaus_drop"), worker="cs-intel"),
    Kind("public_feeds", "CISA KEV and NVD", "Vulnerability feeds",
         "CISA Known Exploited Vulnerabilities and new critical and high CVEs from NVD, through the egress proxy.", True,
         (Field("kev", "CISA Known Exploited Vulnerabilities", kind="bool", required=False, default=1),
          Field("nvd", "NVD new CVEs", kind="bool", required=False, default=1),
          Field("nvd_severity", "NVD severities", kind="select", required=False, default="high",
                options=("critical", "high"), help="high = critical and high"),
          Field("nvd_days", "NVD: CVEs published in the last (days)", kind="int", required=False, min=1, max=30,
                default=7),
          _interval(60)),
         status_sources=("cisa_kev", "nvd"), worker="cs-intel"),

    # Templates an administrator adds on the page. Each names its fixed internet destinations.
    Kind("virustotal", "VirusTotal", "Threat intelligence",
         "Reputation of IP addresses, domains and file hashes from about 70 security vendors.", True,
         (Field("api_key", "API key", secret=True, kind="password"), *_LOOKUP_FIELDS, *_limits(4, 500)),
         worker="cs-intel", addable=True, hosts=("www.virustotal.com",),
         lookup_kinds=("ip", "domain", "sha256", "md5"), notes=(_NOT_SENT,
                                                             "The free API key allows 4 lookups a minute and 500 a day; it must not be used for commercial services.")),
    Kind("otx", "AlienVault OTX", "Threat intelligence",
         "LevelBlue Open Threat Exchange: community pulses for IPs, domains and hashes, and indicators from the pulses you subscribe to.",
         True, (Field("api_key", "API key (OTX settings page)", secret=True, kind="password"), *_LOOKUP_FIELDS,
                Field("feed", "Import indicators from subscribed pulses", kind="bool", required=False, default=1),
                _interval(60), *_limits(60, 10000)),
         worker="cs-intel", addable=True, hosts=("otx.alienvault.com",), lookup_kinds=("ip", "domain", "sha256", "md5"),
         feed=True, notes=(_NOT_SENT,)),
    Kind("abuseipdb", "AbuseIPDB", "Threat intelligence",
         "Abuse reports and a confidence score for IP addresses.", True,
         (Field("api_key", "API key", secret=True, kind="password"), *_LOOKUP_FIELDS,
          Field("feed", "Import the blocklist (confidence 100)", kind="bool", required=False, default=0,
                help="The free plan allows 5 blocklist downloads a day."),
          _interval(1440), *_limits(30, 1000)),
         worker="cs-intel", addable=True, hosts=("api.abuseipdb.com",), lookup_kinds=("ip",), feed=True,
         notes=(_NOT_SENT,)),
    Kind("abusech", "abuse.ch (ThreatFox, MalwareBazaar, URLhaus)", "Threat intelligence",
         "Malware indicators: ThreatFox IOCs, MalwareBazaar samples and URLhaus malicious hosts.", True,
         (Field("auth_key", "Auth-Key (abuse.ch account)", secret=True, kind="password"), *_LOOKUP_FIELDS,
          Field("feed", "Import ThreatFox indicators of the last day", kind="bool", required=False, default=1),
          _interval(60), *_limits(30, 5000)),
         worker="cs-intel", addable=True,
         hosts=("threatfox-api.abuse.ch", "mb-api.abuse.ch", "urlhaus-api.abuse.ch"),
         lookup_kinds=("ip", "domain", "sha256", "md5"), feed=True, notes=(_NOT_SENT,)),
    Kind("feed", "Indicator feed (URL)", "Threat intelligence",
         "Any HTTPS list of IP addresses, networks, domains or file hashes, one per line or in a CSV column.", True,
         (Field("url", "Feed URL (https)", kind="url"),
          Field("format", "Format", kind="select", required=False, default="lines", options=("lines", "csv")),
          Field("column", "CSV column (1 = first)", kind="int", required=False, min=1, max=50, default=1),
          Field("indicator_type", "Indicators in the feed", kind="select", required=False, default="auto",
                options=("auto", "ip", "cidr", "domain", "sha256", "md5")),
          Field("severity", "Severity of a match", kind="select", required=False, default="high",
                options=("critical", "high", "medium")),
          _interval(60),
          Field("header_name", "API key header (optional)", required=False, help="For example X-API-Key"),
          Field("header_value", "API key (optional)", secret=True, kind="password", required=False)),
         worker="cs-intel", addable=True, multiple=True, feed=True,
         notes=("Nothing is sent to the feed except the request for the list (and the API key, if set).",)),

    Kind("advisory_feed", "Advisory feed (URL)", "Vulnerability feeds",
         "Any RSS or Atom feed of security advisories or CVEs (vendor PSIRT, national CERT); CVE numbers are picked out.",
         True,
         (Field("url", "Feed URL (https)", kind="url"),
          Field("severity", "Severity to show", kind="select", required=False, default="high",
                options=("critical", "high", "medium", "info")),
          _interval(360),
          Field("header_name", "API key header (optional)", required=False, help="For example X-API-Key"),
          Field("header_value", "API key (optional)", secret=True, kind="password", required=False)),
         worker="cs-intel", addable=True, multiple=True, feed=True,
         notes=("Advisories appear on the Threat Intelligence page. Nothing is sent to the feed except the request.",)),

    Kind("xposedornot", "XposedOrNot (free breach check)", "Dark web and exposure",
         "Finds your own email accounts in public data breaches and leaks traded on the dark web: which breach, when, "
         "which data and how exposed the password was.", True,
         (Field("domains", "Your email domains", help="Comma-separated, for example example.com. Only accounts of "
                "these domains are ever checked."),
          Field("api_key", "Domain API key (optional)", secret=True, kind="password", required=False,
                help="Free from xposedornot.com after you verify the domain: one call then returns every breached "
                     "address of the domain. Without a key, accounts are checked one by one."),
          Field("per_day", "Accounts checked per day (without a key)", kind="int", required=False, min=1, max=90,
                default=20, help="The free service allows 100 checks a day; each account is re-checked every 30 days."),
          _interval(60)),
         worker="cs-intel", addable=True, hosts=("api.xposedornot.com",), feed=True,
         notes=("Only the email addresses of your own domains are sent, one at a time (with a domain key, only the key): "
                "never passwords, names, logs or anything else.",
                "Accounts checked: those that sign in to Microsoft 365, administrators first.",
                "The free service is meant for low-volume use; XposedOrNot offers a paid plan for higher limits.")),
    Kind("hibp", "Have I Been Pwned (paid)", "Dark web and exposure",
         "Domain search of Have I Been Pwned: every address of your verified domain found in a breach.", True,
         (Field("domains", "Your email domains", help="Comma-separated. Each must be verified in your Have I Been "
                "Pwned dashboard."),
          Field("api_key", "API key", secret=True, kind="password",
                help="Needs a paid subscription that covers the size of your domain."),
          _interval(1440)),
         worker="cs-intel", addable=True, hosts=("haveibeenpwned.com",), feed=True,
         notes=("Only the domain name and the API key are sent.",
                "Optional: XposedOrNot covers most of the same breaches for free.")),

    Kind("hudsonrock", "Hudson Rock infostealer check (free, no key)", "Dark web and exposure",
         "Computers infected by password-stealing malware (infostealers) that held logins of your domain: a daily "
         "domain summary (employee and user credentials captured, newest infection, login pages, malware families) "
         "and a check of each of your staff addresses (infection date, computer name, operating system, malware "
         "location, antivirus). Uses Hudson Rock's free endpoints, which need no key.", True,
         (Field("domains", "Your domains", help="Comma-separated, for example example.com. Only the domain name and "
                "your own staff addresses are sent."),
          Field("per_day", "Staff addresses checked per day", kind="int", required=False, min=1, max=1000,
                default=1000, help="Each address is re-checked every 30 days. Order: accounts with failed "
                "Microsoft 365 sign-ins, then administrators and accounts without MFA, then every user. At most "
                "120 per hourly run, well within the service's limits."),
          _interval(60)),
         worker="cs-intel", addable=True, hosts=("cavalier.hudsonrock.com",), feed=True,
         notes=("Free community endpoints of Hudson Rock (an infostealer intelligence company), no key or sign-up. "
                "Sent: the domain name once a day and your own staff addresses one at a time, nothing else.",
                "The free data is limited: no list of accounts for the domain, no site per stolen login, passwords "
                "masked (and never stored here). An infected staff address is a finding on Alerts (DW-03).")),

    Kind("email_dns", "Email domain security (DNS)", "Email security",
         "Checks the public mail records of your own domains every day: SPF, DKIM, DMARC, MX, MTA-STS and TLS "
         "reporting, with a grade per domain and what to fix, on the Email Security page. Read-only: nothing is changed.", True,
         (Field("domains", "Your mail domains", required=False,
                help="Comma-separated, for example example.com. Empty: the domains of your Microsoft 365 tenant."),
          _interval(1440)),
         worker="cs-intel", addable=True, hosts=("cloudflare-dns.com",), feed=True,
         notes=("Looks up public DNS records through DNS over HTTPS at Cloudflare (cloudflare-dns.com). Sent: only the "
                "names of your domains' public records, for example _dmarc.example.com. Never mail, addresses or logs.",)),

    Kind("attack_surface", "Attack surface (passive)", "Attack surface",
         "Finds your internet-facing names every day from public certificate-transparency logs and public DNS: where "
         "each points, certificates about to expire, possible subdomain takeovers, internal addresses in public DNS, "
         "and remote-access or test systems visible to anyone. Passive: nothing is ever sent to your hosts, no scans.", True,
         (Field("domains", "Your domains", required=False,
                help="Comma-separated, for example example.com. Empty: the domains of your Microsoft 365 tenant."),
          _interval(1440)),
         worker="cs-intel", addable=True, hosts=("crt.sh", "cloudflare-dns.com"), feed=True,
         notes=("Reads certificate-transparency logs at crt.sh (sent: your domain names) and resolves each name found "
                "through DNS over HTTPS at Cloudflare (sent: the names). Your own hosts are never contacted.",)),
    Kind("azure", "Microsoft Azure", "Cloud security",
         "Defender for Cloud secure score, open recommendations, Defender plans and security alerts, with cost by "
         "service and Azure Advisor savings, for every subscription the app can see. Read-only, on the Microsoft Azure page.",
         True,
         (Field("tenant_id", "Tenant ID", help="Entra admin center, Overview: Tenant ID (a GUID)."),
          Field("client_id", "Application (client) ID",
                help="The app registration's Application (client) ID. You can reuse the app registered for Microsoft 365."),
          Field("client_secret", "Client secret", secret=True, kind="password",
                help="The app, Certificates & secrets, New client secret: copy the Value (shown once). Make a separate "
                     "secret for this card and note its expiry date."),
          Field("subscriptions", "Subscription IDs (optional)", required=False,
                help="Comma-separated subscription IDs to limit the checks to. Empty: every subscription the app can see."),
          _interval(360)),
         worker="cs-intel", addable=True, hosts=("login.microsoftonline.com", "management.azure.com", "graph.microsoft.com"), feed=True,
         notes=("Give the app three built-in roles on each subscription (Subscriptions, Access control (IAM), Add role "
                "assignment), or once on a management group above them: Reader, Security Reader and Cost Management "
                "Reader. All three are read-only.",
                "Read-only: nothing is created, changed or deleted in Azure. A part whose role is missing is skipped and "
                "named on the page; the rest still shows.",
                "Secure score, recommendations and alerts come from Defender for Cloud. Its free tier gives the score "
                "and recommendations; security alerts need a paid Defender plan on the subscription.",
                "The same Reader role also covers the checks that need no paid plan: machines the internet can reach on "
                "management or database ports (network security group rules), Azure Policy compliance, and the activity "
                "log of the last 48 hours (access granted, firewall rules changed, logging removed, commands run on "
                "machines). These raise findings on the Alerts page.",
                "Optional, for password-guessing and password-spray detection on this tenant's sign-ins: add the "
                "Microsoft Graph application permission AuditLog.Read.All to the app and grant admin consent. Microsoft "
                "requires Entra ID P1 or P2 in the tenant for sign-in logs.",
                "Requests go through the egress proxy to login.microsoftonline.com, management.azure.com and "
                "graph.microsoft.com only, after approval under Internet access.")),
    Kind("oci", "Oracle Cloud (OCI)", "Cloud security",
         "Cloud Guard security score and problems, cost by service and Cloud Advisor savings for an Oracle Cloud "
         "tenancy. Read-only, on the Oracle Cloud page.", True,
         (Field("tenancy", "Tenancy OCID", help="Oracle Cloud console, profile menu, Tenancy: OCID (starts ocid1.tenancy)."),
          Field("user", "User OCID", help="The read-only user created for this: Identity, Users, the user: OCID "
                                          "(starts ocid1.user)."),
          Field("fingerprint", "API key fingerprint", help="The user, API keys, Add API key: the fingerprint shown after "
                                                           "adding the key (aa:bb:cc:…)."),
          Field("private_key", "API private key", secret=True, kind="password",
                help="The private key file downloaded when the API key was added. Paste the whole file, including the "
                     "BEGIN and END lines. It must have no passphrase."),
          Field("region", "Home region", help="The tenancy's home region identifier, for example me-dubai-1, "
                                              "me-abudhabi-1 or eu-frankfurt-1."),
          Field("cloudguard_region", "Cloud Guard reporting region (optional)", required=False,
                help="Only if Cloud Guard reports in another region than the home region."),
          _interval(360)),
         worker="cs-intel", addable=True, feed=True,
         notes=("Create a group for the user and add this policy in the root compartment, all read-only: "
                "Allow group <group> to inspect tenancies in tenancy; "
                "Allow group <group> to read cloud-guard-family in tenancy; "
                "Allow group <group> to read usage-report in tenancy; "
                "Allow group <group> to read optimizer-api-family in tenancy.",
                "Read-only: nothing is created, changed or deleted in Oracle Cloud. A part whose policy is missing is "
                "skipped and named on the page; the rest still shows.",
                "Cloud Guard is free and must be enabled in the tenancy for the score and problems.",
                "Requests go through the egress proxy to four Oracle hosts of your region only (identity, "
                "cloudguard-cp-api, usageapi and optimizer), after approval under Internet access.")),
    Kind("aws", "Amazon Web Services", "Cloud security",
         "Security Hub controls and standards, GuardDuty findings, machines open to the internet, risky changes and "
         "console sign-in attacks from CloudTrail, with cost and savings, for one AWS account. Read-only, on the "
         "Amazon Web Services page.", True,
         (Field("access_key_id", "Access key ID", help="IAM, Users, the read-only user made for this, Security credentials, "
                                                       "Create access key: the Access key ID."),
          Field("secret_access_key", "Secret access key", secret=True, kind="password",
                help="Shown once when the access key is created."),
          Field("region", "Home region", help="The region where Security Hub collects findings and most resources run, "
                                              "for example me-central-1, eu-west-1 or us-east-1."),
          Field("regions", "Further regions (optional)", required=False,
                help="Up to 3 more regions to check for GuardDuty findings and machines open to the internet, comma-separated."),
          Field("read_cost", "Read cost", kind="bool", required=False, default=1,
                help="AWS charges 0.01 USD for each Cost Explorer request: about 1.50 USD a month at the default interval."),
          _interval(360)),
         worker="cs-intel", addable=True, feed=True,
         notes=("Create an IAM user for this (no console access) and attach two AWS-managed policies, both read-only: "
                "SecurityAudit and AWSBillingReadOnlyAccess. Then create an access key for it.",
                "Read-only: nothing is created, changed or deleted in AWS. A part whose permission is missing is skipped "
                "and named on the page; the rest still shows.",
                "Security Hub gives the recommendations, the score and the compliance standards; GuardDuty gives the "
                "alerts, including SSH and RDP brute force. Both are paid AWS services switched on per region. The "
                "checks that need neither still work: machines open to the internet, changes and console sign-in "
                "attacks from CloudTrail (the free 90-day event history), root user MFA and access keys.",
                "Savings come from Cost Optimization Hub, which is free but must be enrolled once (Billing and Cost "
                "Management, Cost Optimization Hub).",
                "Requests go through the egress proxy to the AWS API hosts of your regions only, after approval under "
                "Internet access.")),
    Kind("gcp", "Google Cloud", "Cloud security",
         "Security Command Center findings and compliance standards, machines open to the internet, risky changes "
         "from the admin activity logs, saving recommendations and cost, for your Google Cloud projects. Read-only, on "
         "the Google Cloud page.", True,
         (Field("service_account_key", "Service account key (JSON)", secret=True, kind="password",
                help="IAM & Admin, Service Accounts, the account made for this, Keys, Add key, JSON. Paste the whole "
                     "downloaded file, from { to }."),
          Field("projects", "Project IDs (optional)", required=False,
                help="Comma-separated project IDs to check (at most 10). Empty: the service account's own project."),
          Field("organization", "Organization ID (optional)", required=False,
                help="Only if Security Command Center is activated for the whole organization: its numeric ID "
                     "(IAM & Admin, Settings). Empty: findings are read per project."),
          Field("billing_table", "Billing export table (optional)", required=False,
                help="For cost: the BigQuery table of the standard usage cost export, written project.dataset.table "
                     "(Billing, Billing export). Empty: no cost is shown."),
          _interval(360)),
         worker="cs-intel", addable=True, feed=True,
         hosts=("oauth2.googleapis.com", "cloudresourcemanager.googleapis.com", "securitycenter.googleapis.com",
                "compute.googleapis.com", "logging.googleapis.com", "recommender.googleapis.com", "bigquery.googleapis.com"),
         notes=("Create a service account for this and give it these roles, all read-only: Security Center Findings "
                "Viewer (on the organization, or on each project), and on each project Compute Viewer, Logs Viewer and "
                "Recommender Viewer. For cost add BigQuery Job User on the billing project and BigQuery Data Viewer on "
                "the export dataset.",
                "Read-only: nothing is created, changed or deleted in Google Cloud. A part whose role is missing is "
                "skipped and named on the page; the rest still shows.",
                "Findings come from Security Command Center. Its free Standard tier gives misconfigurations; threat "
                "alerts such as SSH brute force need the Premium tier. Google Cloud has no overall security score in "
                "its API, and user sign-ins are in Google Workspace, not in the project, so neither is shown.",
                "Google has no cost API: cost is read from the billing export table in BigQuery when one is named. "
                "BigQuery bills the query by bytes scanned, which for this table is normally within the free allowance.",
                "Requests go through the egress proxy to seven googleapis.com hosts only, after approval under "
                "Internet access.")),
    Kind("clear_ndr", "Clear NDR", "Network",
         "Suricata network detections from Clear NDR, read-only through its API.", True,
         (Field("address", "Clear NDR address", help="Private IP address of the Clear NDR web interface, with :port if "
                "not 443, for example 172.16.30.169. Changing it asks for your authentication code; the server firewall "
                "follows within a minute."),
          Field("api_token", "API token", secret=True, kind="password",
                help="In Clear NDR: account menu (top right), Account settings, Edit token, Regenerate. Use a user that "
                     "can only view events."),
          Field("min_severity", "Lowest alert severity copied", kind="select", required=False, default="2 (medium)",
                options=("1 (high)", "2 (medium)", "3 (low)"),
                help="Suricata severity: 1 is the most serious. Lower-severity alerts stay in Clear NDR."),
          Field("api_path", "API path", required=False, default="/rest/",
                help="Leave /rest/ unless Clear NDR sits behind single sign-on (for example Authentik) and its web "
                     "server has a separate path for this server, such as /cs-rest/.")),
         worker="cs-ndr",
         notes=("Read-only: the connector only reads alerts; it never changes rules or settings in Clear NDR.",
                "The certificate is pinned: a test shows the certificate Clear NDR presents, and an administrator trusts it.",
                "The firewall lets only this connector reach the Clear NDR address, over TCP to that port only.")),
    Kind("fortigate", "FortiGate", "Network",
         "IPS, antivirus, malicious web and failed login events from the FortiGate's own logs, read-only through its REST API.",
         True,
         (Field("address", "FortiGate management address", help="Private IP address of the FortiGate's HTTPS "
                "administration, with :port if not 443 (for example 172.16.30.1:8443). Add the HA partner's address "
                "after a comma if it has its own. Changing it asks for your authentication code; the server firewall "
                "follows within a minute."),
          Field("api_token", "REST API token", secret=True, kind="password",
                help="System, Administrators, Create New, REST API Admin, with a read-only administrator profile and "
                     "this server's address as the only trusted host. The token is shown once on the FortiGate."),
          Field("vdom", "VDOM", required=False, default="root"),
          Field("trusted_ranges", "Trusted site ranges", required=False,
                help="Public address ranges of your own offices and partner sites, comma-separated (for example "
                     "94.57.99.0/24, 2.50.6.4/32). A VPN login after failures from these is treated as expected; from "
                     "anywhere else it needs a check."),
          Field("log_source", "Read logs from", kind="select", required=False, default="disk",
                options=("disk", "memory", "fortianalyzer"),
                help="Where the FortiGate keeps its logs (Log & Report, Log Settings). fortianalyzer = the FortiGate "
                     "asks its FortiAnalyzer."),
          Field("ips_min_severity", "Lowest IPS severity copied", kind="select", required=False, default="high",
                options=("critical", "high", "medium"))),
         worker="cs-fortigate",
         notes=("Read-only: the token's profile needs read access only (Log & Report, System); nothing is changed on the FortiGate.",
                "Kept as alerts: IPS and DoS detections, antivirus, blocked malicious, phishing and spam sites, and failed "
                "VPN, administrator and firewall logins. Traffic logs stay on the FortiGate.",
                "The certificate is pinned: a test shows the certificate the FortiGate presents, and an administrator trusts it.",
                "The firewall lets only this connector reach the FortiGate address, over TCP to that port only.")),
    Kind("paloalto", "Palo Alto firewall", "Network",
         "Threat, URL filtering, WildFire, GlobalProtect, authentication and configuration events from a Palo Alto "
         "Networks firewall's own logs, read-only through the PAN-OS XML API.", True,
         (Field("address", "Firewall management address", help="Private IP address of the firewall's HTTPS "
                "management interface, with :port if not 443 (for example 172.16.30.2). Add the HA partner's address "
                "after a comma. Changing it asks for your authentication code; the server firewall follows within a "
                "minute."),
          Field("api_key", "XML API key", secret=True, kind="password",
                help="Device, Administrators, Add: an account with the role Superuser (read-only), or a custom role "
                     "whose XML API allows only Log and Operational Requests and whose web interface is off. Generate "
                     "that account's key once with the API keygen request (type=keygen) and paste it here."),
          Field("min_severity", "Lowest threat severity copied", kind="select", required=False, default="high",
                options=("critical", "high", "medium"),
                help="For IPS, spyware and scan detections. Malware, WildFire and malicious sites are always copied.")),
         worker="cs-paloalto",
         notes=("Read-only: only log queries and show commands are sent; nothing is configured or committed.",
                "Kept as alerts: IPS, spyware and C2, malware and WildFire verdicts, malicious and phishing sites, "
                "failed GlobalProtect and firewall logins, administrator sign-ins and configuration changes. Traffic "
                "logs stay on the firewall.",
                "The certificate is pinned: a test shows the certificate the firewall presents, and an administrator "
                "trusts it.",
                "The server firewall lets only this connector reach the Palo Alto address, over TCP to that port only.")),
    Kind("veeam", "Veeam Backup & Replication", "Backup",
         "Backup repositories from the Veeam backup server: free space, and whether immutability is switched on. "
         "Read-only through the Veeam REST API. Job results and tampering come from the event log through Wazuh.", True,
         (Field("address", "Backup server address", help="Private IP address of the Veeam Backup & Replication "
                "server, with :port if the REST API is not on 9419 (for example 172.16.60.100). Changing it asks for "
                "your authentication code; the server firewall follows within a minute."),
          Field("username", "Veeam account (read-only)", vault=True,
                help="An account with the Veeam role Veeam Backup Viewer only, for example svc-cybersentinel or "
                     "DOMAIN\\svc-cybersentinel. In Veeam, Users and Roles, mark it as a service account: the REST API "
                     "cannot answer an MFA prompt."),
          Field("password", "Account password", secret=True, kind="password")),
         worker="cs-veeam",
         notes=("Read-only: the connector signs in and then only reads (GET) the repository lists. The Veeam Backup "
                "Viewer role cannot change or delete anything in Veeam.",
                "Needs the Veeam REST API (Veeam 12 or later; Enterprise Plus or Veeam Universal Licence).",
                "The certificate is pinned: a test shows the certificate the backup server presents, and an "
                "administrator trusts it. The password is sent only after that.",
                "The server firewall lets only this connector reach the Veeam address, over TCP to that port only.")),
    Kind("sentinelone", "SentinelOne", "Endpoint and SIEM",
         "EDR threats and agent status from the SentinelOne management console, read-only through its API.", True,
         (Field("console_url", "Management console address", kind="url",
                help="The address you sign in to, for example https://usea1-company.sentinelone.net. Saving it asks "
                     "for internet access to that host, which an administrator approves under Internet access."),
          Field("api_token", "API token", secret=True, kind="password",
                help="Settings, Users, Service Users, Create New: role Viewer, scope Account or Site, then copy the "
                     "token (shown once). Service user tokens expire: note the date."),
          Field("response_isolation", "Isolation by Cyber Sentinel", kind="select", options=("off", "on"),
                default="off", required=False,
                help="On: after approval on the Response page, Cyber Sentinel disconnects that one computer from "
                     "the network through SentinelOne, and reconnects it on request. Needs the response token "
                     "below. Changing this asks for an authentication code."),
          Field("response_token", "Response API token (optional)", secret=True, kind="password", required=False,
                help="Only for isolation. A second service user whose role can disconnect and reconnect endpoints "
                     "and nothing else. Leave empty to keep SentinelOne read-only.")),
         worker="cs-s1",
         notes=("Reading uses the Viewer token, which cannot change anything. Nothing is changed in SentinelOne "
                "unless isolation is switched on here with a second token; then the only changes are disconnecting "
                "one computer from the network and reconnecting it, each approved on the Response page.",
                "Kept as alerts: threats (malicious and not mitigated opens an incident on its own). The agent list "
                "appears with the endpoints.",
                "Requests go through the egress proxy, to the approved console host only.")),
    Kind("m365", "Microsoft 365 / Entra ID", "Identity and cloud",
         "Security alerts, risky and failed sign-ins and identity posture from Microsoft Graph, read-only.", True,
         (Field("tenant_id", "Tenant ID", help="Entra admin center, Overview: Tenant ID (a GUID)."),
          Field("client_id", "Application (client) ID",
                help="Entra admin center, App registrations, New registration (single tenant, no redirect URI), "
                     "then copy its Application (client) ID."),
          Field("client_secret", "Client secret", secret=True, kind="password",
                help="The app, Certificates & secrets, New client secret: copy the Value (shown once). Note the expiry "
                     "date."),
          Field("org_addresses", "Organisation internet addresses (optional)", required=False,
                help="Your offices' public addresses or networks, comma-separated (for example 203.0.113.10, "
                     "198.51.100.0/28). A successful sign-in from them is normal. Addresses that 5 or more accounts "
                     "sign in from are also learned automatically and listed on M365 Security."),
          Field("never_use_accounts", "Emergency (never-use) accounts", required=False,
                default="emergency, breakglass, break-glass, break.glass",
                help="Accounts that should never sign in (break-glass): full addresses, or words in the account "
                     "name, comma-separated. Any sign-in attempt on them, failed or successful, opens an incident.")),
         worker="cs-m365", hosts=("login.microsoftonline.com", "graph.microsoft.com", "manage.office.com"),
         notes=("API permissions, type Application, all read-only, then Grant admin consent: SecurityAlert.Read.All, "
                "IdentityRiskEvent.Read.All, AuditLog.Read.All, Policy.Read.All, Directory.Read.All.",
                "Sign-in logs need Entra ID P1 and risk detections P2; whatever the licence does not cover is skipped "
                "and named on the card.",
                "Kept as alerts: security alerts, risk detections, failed sign-ins (wrong password, unknown user, "
                "lockout) and a successful sign-in only when it is suspicious for that account (after its own "
                "failures from a new address, from a spraying address, with a risk detection, or from a new country), "
                "slow attempts on one account over 24 hours, emergency-account use, and directory changes (admin roles, "
                "app consents and secrets, Conditional Access, MFA methods, guests). "
                "User names stay in the data, never in titles. Posture (MFA, Conditional Access, admins) appears on M365 Security.",
                "Mailbox and SharePoint / OneDrive alerts (optional): add the permission Office 365 Management APIs > "
                "ActivityFeed.Read (Application) with admin consent and approve manage.office.com. Kept: inbox rules "
                "that forward mail outside or hide mail, mailbox forwarding, transport rules that copy mail, full "
                "access / Send As grants, 'anyone' links, guest sharing, malware in files, mass download or delete.",
                "Requests go through the egress proxy to login.microsoftonline.com, graph.microsoft.com and "
                "manage.office.com only, after approval under Internet access. Nothing is changed in the tenant "
                "(the activity feed needs a subscription started for this app, which collects audit content only).")),
    Kind("teams", "Microsoft Teams channel", "Notifications",
         "Posts new high and critical incidents, and incidents nobody picked up in time (escalations), to a Teams "
         "channel through a Workflows webhook.", True,
         (Field("webhook_url", "Webhook URL", secret=True, kind="password",
                help="In Teams: the channel's ... menu, Workflows, 'Send webhook alerts to a channel', then copy the "
                     "URL it shows. Anyone with the URL can post to the channel: treat it like a password."),
          Field("min_severity", "Lowest severity posted", kind="select", required=False, default="high",
                options=("critical", "high", "medium")),
          Field("new_incidents", "Post new incidents", kind="bool", required=False, default=1),
          Field("escalations", "Post escalations", kind="bool", required=False, default=1,
                help="Incidents nobody picked up within the escalation timers (Incidents page)."),
          Field("platform", "Post platform problems", kind="bool", required=False, default=1,
                help="Cyber Sentinel itself going blind: OpenBao sealed, a data source silent, agents that stopped "
                     "reporting, and when each is resolved."),
          Field("content", "Message content", kind="select", required=False, default="title",
                options=("title", "minimal"),
                help="title = severity, number, incident title, asset and rule code; minimal = severity, number and "
                     "a link only.")),
         worker="cs-intel", addable=True, multiple=True,
         notes=("Messages go through the egress proxy to the webhook's host only, after approval under Internet access. "
                "Saving the URL sends a test message.",
                "Sent: severity, incident number, status, owner and a link to the console (with 'title' also the incident "
                "title, asset name and rule code). Never alert logs or evidence; nothing can be done from Teams.",
                "Only incidents that appear after the channel is added are posted, never the backlog.")),
    Kind("whatsapp", "WhatsApp numbers", "Notifications",
         "Sends new high and critical incidents, and incidents nobody picked up in time (escalations), to WhatsApp "
         "numbers through your own WhatsApp Business API link.", True,
         (Field("api_url", "API link (messages address)", kind="url",
                help="The address messages are posted to, from your WhatsApp Business account, for example "
                     "https://graph.facebook.com/v21.0/<phone number ID>/messages. Messages are sent in the WhatsApp "
                     "Cloud API format."),
          Field("access_token", "Access token", secret=True, kind="password",
                help="A permanent (system user) token with the whatsapp_business_messaging permission. Treat it "
                     "like a password."),
          Field("recipients", "Numbers to alert",
                help="Up to 5 numbers in international format, comma-separated, for example 971501234567. Saving "
                     "sends a test message to each of them."),
          Field("template_name", "Approved message template", required=False,
                help="WhatsApp delivers free text only to a number that wrote to your business number in the last "
                     "24 hours. For alerts at any time, create a template in your WhatsApp Business account whose "
                     "body is one variable, {{1}}, wait for its approval and enter its name here. Blank = free text."),
          Field("template_language", "Template language", required=False, default="en",
                help="The language code the template was created with, for example en or en_US."),
          *_CHANNEL_FIELDS),
         worker="cs-intel", addable=True, multiple=True,
         notes=("Messages go through the egress proxy to the API link's host only, after approval under Internet "
                "access. Use Test to send a test message to every number.", *_CHANNEL_NOTES)),
    Kind("email", "Email (Microsoft 365 mailbox)", "Notifications",
         "Sends new high and critical incidents, and incidents nobody picked up in time (escalations), by email "
         "from a Microsoft 365 mailbox.", True,
         (Field("tenant_id", "Directory (tenant) ID"),
          Field("client_id", "Application (client) ID",
                help="An app registration used only for sending these messages, with the Microsoft Graph "
                     "application permission Mail.Send and admin consent. Do not reuse the read-only app of the "
                     "Microsoft 365 integration."),
          Field("client_secret", "Client secret", secret=True, kind="password"),
          Field("sender", "Send from (mailbox)", help="A mailbox in that tenant, for example soc-alerts@example.com."),
          Field("recipients", "Send to", help="Up to 10 addresses, comma-separated. Saving sends a test message."),
          *_CHANNEL_FIELDS),
         worker="cs-intel", addable=True, multiple=True,
         hosts=("login.microsoftonline.com", "graph.microsoft.com"),
         notes=("Messages go through the egress proxy to login.microsoftonline.com and graph.microsoft.com only, "
                "after approval under Internet access. The server reaches the internet over HTTPS only, so mail is "
                "sent through Microsoft Graph, not SMTP.",
                "Mail.Send lets the app send as any mailbox of the tenant: limit it to the one sender mailbox with an "
                "application access policy in Exchange Online.", *_CHANNEL_NOTES)),
    Kind("syslog", "Syslog device", "Network", "Switches, routers and appliances by syslog.", False,
         planned="module 8"),
    Kind("active_directory", "Active Directory", "Identity and cloud",
         "Read-only security assessment of the domain: privileged accounts, Kerberos, delegation, passwords and hygiene.",
         True,
         (Field("dcs", "Domain controller addresses", help="Private IP addresses, comma-separated, at most 4, in the "
                "order to try (the next one is used when one is down). Changing them asks for your authentication code; "
                "the server firewall follows within a minute."),
          Field("domain", "Domain name", help="DNS name of the domain, for example corp.example.com"),
          Field("protocol", "Connection", kind="select", required=False, default="ldaps", options=("ldaps", "starttls", "ldap"),
                help="ldaps = LDAPS on port 636; starttls = LDAP on port 389 upgraded to TLS (both need a certificate on "
                     "the DC). ldap = NOT ENCRYPTED, proof of concept only: the account signs in with NTLM (the password "
                     "is not sent), but directory data crosses the LAN in clear. Use only with a Domain Users account."),
          Field("bind_user", "Service account (read-only)", vault=True,
                help="For example svc-cybersentinel@corp.example.com. A plain domain user: no administrator rights needed."),
          Field("bind_password", "Service account password", secret=True, kind="password"),
          Field("interval_hours", "Assess every (hours)", kind="int", required=False, min=1, max=720, default=24),
          Field("stale_days", "Inactive after (days)", kind="int", required=False, min=30, max=730, default=90)),
         worker="cs-ad",
         notes=("Strictly read-only: the collector can only search the directory, and never reads password hashes, "
                "descriptions or LAPS passwords.",
                "Certificates are pinned: a test shows each domain controller's certificate, and an administrator trusts it.",
                "The firewall lets only the collector reach the domain controllers, on TCP 636 and 389.")),
    # Claude review (review.py). Two cards: the provider's key, once for the platform; and each client's own switch.
    Kind("claude", "Claude API (Anthropic)", "AI review",
         "The provider behind the Claude review of incidents: one API key for the platform, used by the AI Gateway "
         "only, through the egress proxy.", True,
         (Field("api_key", "API key", secret=True, kind="password",
                help="A key of an Anthropic organisation that has a zero data retention arrangement. It is stored "
                     "in OpenBao and never shown again."),
          Field("effort", "Depth of the review", kind="select", required=False, default="medium",
                options=("low", "medium", "high"),
                help="How much the model reasons before it answers. Higher is slower and costs more.")),
         worker="cs-ai-worker", hosts=("api.anthropic.com",), opt_in=True,
         notes=("Off until it is switched on here. Nothing is sent for a client until that client's own card, "
                "Claude review of incidents, is switched on as well.",
                "Requests leave through the egress proxy to api.anthropic.com only, after that host is approved "
                "under Internet access. Test sends one short question that holds no client data.",
                "Every request and answer is in the AI audit trail, marked with the provider.")),
    Kind("claude_review", "Claude review of incidents", "AI review",
         "Sends the evidence pack of this client's incidents in the Alert and Fast path lanes to Claude for a second "
         "review, next to the score engine. Advisory: it changes nothing on an incident by itself.", True,
         (Field("agreement", "Written agreement of the client",
                help="The reference of the client's written agreement to send incident data to the provider, for "
                     "example a contract clause or a signed form and its date. Nothing is sent without it."),
          Field("mask", "Mask user names and internal addresses", kind="bool", required=False, default=1,
                help="User names, computer names, email addresses and private IP addresses are replaced by "
                     "placeholders before anything is sent, and put back in the answer shown here."),
          Field("daily_cap", "Reviews per day, at most", kind="int", required=False, min=1, max=500, default=20)),
         opt_in=True,
         notes=("Off until it is switched on here, per client. Only incidents in the Alert and Fast path lanes are "
                "sent, at most the number per day set above.",
                "When it is off, over its daily number or the provider cannot be reached, nothing is sent and the "
                "incident says so: the local model's opinion (AI triage) is then the only AI opinion on it.")),
)
BY_NAME = {k.name: k for k in CATALOGUE}

# Services the platform runs once for every customer: the MISP on this server, public feeds, and reputation lookups
# with the platform's own API keys. Everything else is one customer's own source. Migration 0035 marks their rows.
SHARED = frozenset({"misp", "indicator_feeds", "public_feeds", "virustotal", "otx", "abuseipdb", "abusech", "feed",
                    "advisory_feed", "claude"})


# Built-in integrations with their own connector container and their own proxy allowlist (only their hosts).
# "claude": the AI Gateway's list, api.anthropic.com once it is approved.
OWN_EGRESS = ("sentinelone", "m365", "claude")
MAX_EGRESS_HOSTS = 25      # approved internet destinations for added integrations, at most
HOST_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def kind_of(db: Session, name: str) -> Kind | None:
    """The catalogue entry behind an integration: built in by name, or the template of one added on the page."""
    k = BY_NAME.get(name)
    if k is not None and not k.addable:
        return k
    r = Integration.find(db, name)
    return BY_NAME.get(r.template) if r is not None and r.template else None


def instances(db: Session) -> list[tuple[str, Kind, Integration | None]]:
    """Every integration on the page: built-in ones (always), then the ones added from templates."""
    rows = {r.name: r for r in db.execute(select(Integration)).scalars()}
    out = [(k.name, k, rows.get(k.name)) for k in CATALOGUE if k.available and not k.addable]
    out += [(r.name, BY_NAME[r.template], r) for r in sorted(rows.values(), key=lambda r: r.created_at or r.updated_at)
            if r.template in BY_NAME]
    return out


def added(db: Session, template: str | None = None) -> list[Integration]:
    q = select(Integration).where(Integration.template.is_not(None))
    if template:
        q = q.where(Integration.template == template)
    return list(db.execute(q.order_by(Integration.name)).scalars())


def row(db: Session, name: str) -> Integration:
    r = Integration.find(db, name)
    if r is None:
        k = BY_NAME.get(name)
        r = Integration(name=name, shared=name in SHARED, enabled=not (k and k.opt_in), settings={}, secret_fields=[],
                        updated_at=datetime.now(UTC), updated_by="system")
        db.add(r)
        db.flush()
    return r


def vault_path(db: Session, name: str) -> str:
    """Where an integration's credentials live in OpenBao. The first customer's and the shared services' stay at
    connectors/<name>, where they were before there were customers; every other customer has its own branch."""
    cid = scope_of(db)
    k = kind_of(db, name)
    if cid is None or (k is not None and k.shared):
        return f"connectors/{name}"
    first = db.execute(select(func.min(Customer.id))).scalar_one()
    return f"connectors/{name}" if cid == first else f"customers/{cid}/connectors/{name}"


def enabled(db: Session, name: str) -> bool:
    r = Integration.find(db, name)
    if r is None:                             # integrations deployed before this page stay on; opt-in ones are off
        k = BY_NAME.get(name)
        return not (k and k.opt_in)
    return r.enabled


def settings(db: Session, name: str) -> dict:
    """Stored settings over the template's defaults (database fields only; secrets live in OpenBao)."""
    r = Integration.find(db, name)
    k = kind_of(db, name)
    out = {f.key: f.default for f in (k.fields if k else ()) if not f.in_vault and f.default is not None}
    out.update((r.settings or {}) if r else {})
    return out


def hosts_for(kind: Kind, values: dict) -> tuple[str, ...]:
    """Internet destinations an integration needs: fixed per template, the host of a feed URL, or the host of a
    Teams webhook (recorded when the URL is stored, since the URL itself is kept in OpenBao)."""
    if kind.name == "teams":
        host = str(values.get("webhook_host") or "").lower()
        return (host,) if host else ()
    if kind.name in ("feed", "advisory_feed", "sentinelone", "whatsapp"):
        key = {"sentinelone": "console_url", "whatsapp": "api_url"}.get(kind.name, "url")
        host = (urllib.parse.urlsplit(str(values.get(key) or "")).hostname or "").lower()
        return (host,) if host else ()
    if kind.name == "oci":
        from . import cloud_oci
        return cloud_oci.hosts(values)
    if kind.name == "aws":
        from . import cloud_aws
        return cloud_aws.hosts(values)
    return kind.hosts


def request_egress(db: Session, hosts: tuple[str, ...], by: str, approve: bool = False) -> list[str]:
    """List the internet destinations an integration needs. approve=True: an administrator of the provider entered
    the destination on the Integrations page, so a new or waiting host is approved in the same step (those are
    returned, for the audit log). A host that was refused or revoked stays so until someone approves it under
    Internet access; internal names are never approved; the limit on approved hosts holds."""
    done: list[str] = []
    now = datetime.now(UTC)
    for h in hosts:
        e = db.get(EgressHost, h)
        if e is None:
            e = EgressHost(host=h, status="pending", requested_by=by, requested_at=now)
            db.add(e)
            db.flush()
        if approve and e.status == "pending" and egress_host_allowed(h) is None \
                and len(approved_hosts(db)) < MAX_EGRESS_HOSTS:
            e.status, e.decided_at, e.decided_by = "approved", now, by
            db.flush()
            done.append(h)
    db.flush()
    return done


def egress_host_allowed(host: str) -> str | None:
    """Why a host may never be approved (None when it may): https host names only, never IP addresses,
    internal or reserved names, or the organisation's own domains."""
    from . import lookups
    if not HOST_RE.match(host or ""):
        return "Only public host names can be approved (no IP addresses)"
    try:
        kind, _ = lookups.classify(host)
    except lookups.NotAllowed:
        return "Internal or reserved names are never approved"
    return None if kind == "domain" else "Only public host names can be approved"


def customer_ids(db: Session) -> list[int]:
    """The active customers, the first one first: what a collector goes through on every pass."""
    return list(db.execute(select(Customer.id).where(Customer.active.is_(True)).order_by(Customer.id)).scalars())


def egress_sets(db: Session) -> tuple[dict[str, set[str]], set[str]]:
    """As this session sees them: the hosts of each connector that has its own proxy allowlist, by connector, and
    the hosts of the integrations added on the page (the intel worker's)."""
    own: dict[str, set[str]] = {}
    other: set[str] = set()
    for n, k, _ in instances(db):
        if k.name in OWN_EGRESS:
            own[n] = set(hosts_for(k, settings(db, n)))
        if k.addable:
            other |= set(hosts_for(k, settings(db, n)))
    return own, other


def approved_hosts(db: Session, only: str | None = None,
                   sets: tuple[dict[str, set[str]], set[str]] | None = None) -> list[str]:
    """The proxy allowlist: approved, valid hosts only, capped. only=None: the intel worker's list (hosts used only
    by a connector with its own allowlist are left out); only=<name>: that connector's approved hosts."""
    rows = list(db.execute(select(EgressHost.host).where(EgressHost.status == "approved")
                           .order_by(EgressHost.decided_at, EgressHost.host)).scalars())
    own, other = sets or egress_sets(db)
    if only is not None:
        rows = [h for h in rows if h in own.get(only, set())]
    else:
        exclusive = set().union(*own.values()) - other if own else set()
        rows = [h for h in rows if h not in exclusive]
    return [h for h in rows if egress_host_allowed(h) is None][:MAX_EGRESS_HOSTS]


def egress_users(db: Session) -> dict[str, list[str]]:
    users: dict[str, list[str]] = {}
    for name, k, r in instances(db):
        if k.addable or k.name in OWN_EGRESS:
            for h in hosts_for(k, settings(db, name)):
                users.setdefault(h, []).append(r.label if r and r.label else k.label)
    return users


def egress_state(db: Session, hosts: tuple[str, ...]) -> dict[str, str]:
    """approved | pending | rejected for each host (built-in feeds use the reviewed allowlist in the repository)."""
    rows = {e.host: e.status for e in db.execute(select(EgressHost).where(EgressHost.host.in_(hosts))).scalars()}
    return {h: rows.get(h, "pending") for h in hosts}


def egress_ready(db: Session, name: str) -> tuple[bool, str]:
    k = kind_of(db, name)
    if k is None:
        return False, "Unknown integration"
    state = egress_state(db, hosts_for(k, settings(db, name)))
    waiting = [h for h, st in state.items() if st != "approved"]
    if any(state[h] == "rejected" for h in waiting):
        return False, "Internet access to " + ", ".join(h for h in waiting if state[h] == "rejected") + " was refused"
    if waiting:
        return False, "Waiting for approval of internet access (Integrations, Internet access): " + ", ".join(waiting)
    return True, ""


def note_stored_fields(db: Session, name: str, present: list[str]) -> None:
    """Credentials set at deployment (before this page existed): record which fields are set, never their values."""
    r = row(db, name)
    if not r.secret_fields:
        r.secret_fields, r.secret_updated_by = sorted(present), "deployment"
        db.commit()


def take_test(db: Session, name: str) -> Integration | None:
    """The pending test request for this integration, if any (the worker then runs the test)."""
    r = Integration.find(db, name)
    if r is None or r.test_requested_at is None:
        return None
    done = (r.test_result or {}).get("requested_at")
    return None if done == r.test_requested_at.isoformat() else r


def report_test(db: Session, r: Integration, ok: bool, message: str, **extra) -> None:
    r.test_result = {"ok": ok, "message": message[:1000], "at": datetime.now(UTC).isoformat(),
                     "requested_at": r.test_requested_at.isoformat() if r.test_requested_at else None, **extra}
    db.commit()


def _signature(db: Session, names: tuple[str, ...] | None) -> tuple:
    rows = db.execute(select(Integration.name, Integration.customer_id, Integration.enabled,
                             Integration.updated_at)).all()
    if names is not None:
        rows = [r for r in rows if r[0] in names]
    return tuple(sorted(rows, key=lambda r: (r[0], r[1])))


def wait(seconds: float, names: tuple[str, ...] | None, step: float = 5.0, lookups: bool = False,
         assessments: bool = False) -> None:
    """Sleep, but wake early when a switch or setting changes, a test is requested, (for the intel worker) an
    indicator lookup is waiting or (for the AD collector) an assessment was requested. names=None watches every
    integration, including ones added later."""
    from .db import _sessionmaker
    end = time.monotonic() + seconds
    with _sessionmaker()() as db:
        before = _signature(db, names)
    while time.monotonic() < end:
        time.sleep(min(step, max(0.0, end - time.monotonic())))
        with _sessionmaker()() as db:
            if _signature(db, names) != before:
                return
            watched = names if names is not None else tuple(n for n, _, _ in instances(db))
            if any(take_test(db, n) is not None for n in watched):
                return
            if lookups and db.execute(select(Lookup.id).where(Lookup.status == "pending").limit(1)).first():
                return
            if assessments and db.execute(select(AdAssessment.id).where(AdAssessment.status == "requested")
                                          .limit(1)).first():
                return


def status(db: Session, kind: Kind, name: str | None = None) -> dict:
    name = name or kind.name
    if kind.name == "claude_review":
        # A switch, not a connection: what it has to show is when the last review was made.
        from .models import Incident
        done, tried = db.execute(select(
            func.max(Incident.review_at).filter(Incident.review_lane.is_not(None)),
            func.max(Incident.review_at))).one()
        return {"last_success": done, "last_attempt": tried, "last_error": None}
    if kind.addable:
        f = FeedStatus.find(db, name)
        day = datetime.now(UTC) - timedelta(days=1)
        used = db.execute(select(func.count()).select_from(Lookup).where(
            Lookup.provider == name, Lookup.done_at >= day, Lookup.status.in_(("ok", "error")))).scalar_one()
        return {"last_success": f.last_success if f else None, "last_attempt": f.last_attempt if f else None,
                "last_error": f.last_error if f else None, "items": f.items_total if f else 0,
                "lookups_24h": used}
    if kind.status_sources:
        rows = db.execute(select(FeedStatus).where(FeedStatus.source.in_(kind.status_sources))).scalars().all()
        ok = [r.last_success for r in rows if r.last_success]
        errors = [f"{r.source}: {r.last_error}" for r in rows if r.last_error]
        return {"last_success": max(ok) if ok else None, "last_attempt": max((r.last_attempt for r in rows
                                                                             if r.last_attempt), default=None),
                "last_error": "; ".join(errors)[:500] or None}
    c = ConnectorStatus.find(db, name)
    if c is None:
        return {"last_success": None, "last_attempt": None, "last_error": None}
    return {"last_success": c.last_success, "last_attempt": c.last_attempt, "last_error": c.last_error,
            "detail": c.detail or {}}
