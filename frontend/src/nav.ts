// Console navigation: the 21 areas from the design, grouped the way a SOC works.
// Items the user has no permission for are hidden (the API refuses them anyway).
// Areas whose data source is not installed yet are shown subdued with a "coming soon" page.

export type Icon =
  | "overview" | "pulse" | "incident" | "ai" | "hunt" | "response" | "intel" | "network" | "endpoint"
  | "directory" | "key" | "identity" | "bug" | "globe" | "mail" | "backup" | "check" | "compliance"
  | "report" | "plug" | "users" | "chip" | "log" | "health" | "settings";

export interface NavItem {
  label: string;
  path: string;
  icon: Icon;
  anyOf: string[];
  live: boolean; // false = the area exists in the plan but has no data source yet
  about: string; // one line describing what the page shows
}

export interface NavGroup {
  title: string;
  items: NavItem[];
}

const SOC = ["incidents.read"];
const ASSESS = ["assessments.read", "assessments.run"];

export const NAV: NavGroup[] = [
  {
    title: "Operations",
    items: [
      { label: "Overview", path: "/", icon: "overview", anyOf: ["dashboard.read"], live: true, about: "Security posture at a glance" },
      { label: "Alerts", path: "/soc", icon: "pulse", anyOf: SOC, live: true, about: "Threats to act on now, posture findings and the alert stream" },
      { label: "Alert noise", path: "/soc/noise", icon: "log", anyOf: SOC, live: true, about: "Noisiest rules and agents, agent health and the audited suppression list" },
      { label: "Incidents", path: "/incidents", icon: "incident", anyOf: SOC, live: true, about: "Correlated incidents with timelines, evidence and ownership" },
      { label: "Assets", path: "/assets", icon: "endpoint", anyOf: SOC, live: true, about: "One record per computer: protection, incidents, alerts, vulnerabilities and coverage gaps" },
      { label: "M365 Security", path: "/identity", icon: "identity", anyOf: ASSESS, live: true, about: "Microsoft 365 / Entra ID: attacked accounts, risky sign-ins, MFA and posture" },
      { label: "Dark Web Monitoring", path: "/darkweb", icon: "globe", anyOf: ASSESS, live: true, about: "Own email accounts found in breaches and dark web leaks" },
      { label: "AI Analyst", path: "/ai", icon: "ai", anyOf: ["ai.investigate"], live: true, about: "AI-assisted investigations using local models first, with every step audited" },
      { label: "Threat Hunting", path: "/hunting", icon: "hunt", anyOf: ["hunts.run"], live: true, about: "Hypothesis-driven searches across normalised events" },
      { label: "Response", path: "/response", icon: "response", anyOf: ["response.request", "response.approve"], live: true, about: "Containment actions with human approval" },
    ],
  },
  {
    title: "Threat",
    items: [
      { label: "Threat Intelligence", path: "/intel", icon: "intel", anyOf: SOC, live: true, about: "MISP, CISA KEV, NVD and ATT&CK, matched against your events" },
      { label: "Network Security", path: "/network", icon: "network", anyOf: SOC, live: true, about: "FortiGate and network detection activity" },
      { label: "Palo Alto", path: "/paloalto", icon: "network", anyOf: SOC, live: true, about: "Palo Alto firewall threats, GlobalProtect and administrator activity" },
      { label: "Switches", path: "/switches", icon: "network", anyOf: SOC, live: true, about: "Huawei and HP switches: logins, changes, loops and port problems" },
      { label: "Endpoint Security", path: "/endpoints", icon: "endpoint", anyOf: SOC, live: true, about: "Wazuh and SentinelOne agents, coverage and EDR threats" },
    ],
  },
  {
    title: "Identity",
    items: [
      { label: "Active Directory", path: "/ad", icon: "directory", anyOf: ASSESS, live: true, about: "Read-only AD security assessment: privileged accounts, Kerberos, delegation and hygiene" },
      { label: "Password Audit", path: "/passwords", icon: "key", anyOf: ASSESS, live: true, about: "Password policy and risky password settings from the AD assessment" },
    ],
  },
  {
    title: "Exposure",
    items: [
      { label: "Vulnerabilities", path: "/vulnerabilities", icon: "bug", anyOf: ASSESS, live: true, about: "Risk-ranked vulnerabilities with known-exploited flags" },
      { label: "Attack Surface", path: "/attack-surface", icon: "globe", anyOf: ASSESS, live: true, about: "Internet-facing names from certificate logs and DNS (passive)" },
      { label: "Email Security", path: "/email", icon: "mail", anyOf: ASSESS, live: true, about: "SPF, DKIM, DMARC and mail threat posture" },
      { label: "Backup Security", path: "/backup", icon: "backup", anyOf: ASSESS, live: true, about: "Veeam job results, machines not backed up, deletions, tampering and malware found in backups" },
      { label: "Security Validation", path: "/validation", icon: "check", anyOf: ASSESS, live: true, about: "ATT&CK coverage map: what you can and cannot see" },
    ],
  },
  {
    title: "Cloud",
    items: [
      { label: "Microsoft Azure", path: "/cloud/azure", icon: "globe", anyOf: ASSESS, live: true, about: "Internet exposure, risky changes, sign-in attacks, Defender for Cloud, cost and savings per subscription" },
      { label: "Amazon Web Services", path: "/cloud/aws", icon: "globe", anyOf: ASSESS, live: true, about: "Security Hub, GuardDuty, internet exposure, risky changes and sign-in attacks, with cost and savings for the account" },
      { label: "Google Cloud", path: "/cloud/google", icon: "globe", anyOf: ASSESS, live: true, about: "Security Command Center, internet exposure and risky changes, with cost and savings for the projects" },
      { label: "Oracle Cloud", path: "/cloud/oracle", icon: "globe", anyOf: ASSESS, live: true, about: "Cloud Guard score and problems, with cost and savings for the tenancy" },
    ],
  },
  {
    title: "Governance",
    items: [
      { label: "Compliance", path: "/compliance", icon: "compliance", anyOf: ASSESS, live: true, about: "ISO 27001 controls and the evidence for them" },
      { label: "Reports", path: "/reports", icon: "report", anyOf: ["reports.read"], live: true, about: "Printable PDF reports and CSV exports, with when each was last generated" },
    ],
  },
  {
    title: "Administration",
    items: [
      { label: "Integrations", path: "/integrations", icon: "plug", anyOf: ["connectors.manage"], live: true, about: "Connect Wazuh, FortiGate, Palo Alto, SentinelOne, Clear NDR, MISP and Microsoft 365" },
      { label: "Clients", path: "/admin/clients", icon: "directory", anyOf: ["settings.manage"], live: true, about: "The organisations monitored here; each sees only its own data" },
      { label: "Users and roles", path: "/admin/users", icon: "users", anyOf: ["users.manage", "users.manage.customer"], live: true, about: "Accounts, roles and MFA" },
      { label: "AI providers", path: "/admin/ai", icon: "chip", anyOf: ["ai.providers.manage", "detections.manage"], live: true, about: "Local and external AI models, routing and limits" },
      { label: "Audit log", path: "/admin/audit", icon: "log", anyOf: ["audit.read"], live: true, about: "Tamper-evident record of every action" },
      { label: "Platform health", path: "/admin/health", icon: "health", anyOf: ["dashboard.read"], live: true, about: "Service status" },
      { label: "Settings", path: "/admin/settings", icon: "settings", anyOf: ["settings.manage"], live: true, about: "Organisation, working hours and server settings" },
    ],
  },
];

export const ALL_ITEMS: NavItem[] = NAV.flatMap((g) => g.items);

export function allowed(item: NavItem, permissions: string[]): boolean {
  return item.anyOf.some((p) => permissions.includes(p));
}

export function visibleNav(permissions: string[]): NavGroup[] {
  return NAV.map((g) => ({ ...g, items: g.items.filter((i) => allowed(i, permissions)) })).filter((g) => g.items.length > 0);
}

export const ROLE_NAMES: Record<string, string> = {
  platform_admin: "Platform Administrator",
  soc_analyst: "SOC Analyst",
  soc_lead: "SOC Lead",
  ai_admin: "AI Administrator",
  customer_admin: "Customer Administrator",
  customer_analyst: "Customer Security Analyst",
  customer_viewer: "Customer Viewer / Auditor",
};
