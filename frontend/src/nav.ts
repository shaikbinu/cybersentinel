// The 21-item navigation from the design (section 20). Items the user has no permission for are
// hidden; the API refuses them anyway. "module" says which Phase 2 module brings the page to life.

export interface NavItem {
  n: number;
  label: string;
  path: string;
  anyOf: string[]; // shown when the user holds at least one of these permissions
  module: number; // Phase 2 module that delivers the page; 1 = live now
  children?: NavItem[];
}

const ANY_SOC = ["incidents.read"];
const ASSESS = ["assessments.read", "assessments.run"];

export const NAV: NavItem[] = [
  { n: 1, label: "Overview", path: "/", anyOf: ["dashboard.read"], module: 1 },
  { n: 2, label: "SOC Operations", path: "/soc", anyOf: ANY_SOC, module: 3 },
  { n: 3, label: "Incidents", path: "/incidents", anyOf: ANY_SOC, module: 3 },
  { n: 4, label: "AI Analyst", path: "/ai", anyOf: ["ai.investigate"], module: 5 },
  { n: 5, label: "Threat Hunting", path: "/hunting", anyOf: ["hunts.run"], module: 3 },
  { n: 6, label: "Active Directory", path: "/ad", anyOf: ASSESS, module: 7 },
  { n: 7, label: "Password Audit", path: "/passwords", anyOf: ASSESS, module: 7 },
  { n: 8, label: "Identity Security", path: "/identity", anyOf: ASSESS, module: 8 },
  { n: 9, label: "Network Security", path: "/network", anyOf: ANY_SOC, module: 8 },
  { n: 10, label: "Endpoint Security", path: "/endpoints", anyOf: ANY_SOC, module: 3 },
  { n: 11, label: "Vulnerabilities", path: "/vulnerabilities", anyOf: ASSESS, module: 9 },
  { n: 12, label: "Attack Surface", path: "/attack-surface", anyOf: ASSESS, module: 9 },
  { n: 13, label: "Email Security", path: "/email", anyOf: ASSESS, module: 9 },
  { n: 14, label: "Backup Security", path: "/backup", anyOf: ASSESS, module: 9 },
  { n: 15, label: "Threat Intelligence", path: "/intel", anyOf: ANY_SOC, module: 4 },
  { n: 16, label: "Compliance", path: "/compliance", anyOf: ASSESS, module: 10 },
  { n: 17, label: "Security Validation", path: "/validation", anyOf: ASSESS, module: 10 },
  { n: 18, label: "Response", path: "/response", anyOf: ["response.request", "response.approve"], module: 11 },
  { n: 19, label: "Reports", path: "/reports", anyOf: ["reports.read"], module: 11 },
  { n: 20, label: "Integrations", path: "/integrations", anyOf: ["connectors.manage"], module: 2 },
  {
    n: 21,
    label: "Administration",
    path: "/admin",
    anyOf: ["users.manage", "users.manage.customer", "audit.read", "ai.providers.manage", "settings.manage"],
    module: 1,
    children: [
      { n: 21, label: "Users and roles", path: "/admin/users", anyOf: ["users.manage", "users.manage.customer"], module: 1 },
      { n: 21, label: "AI Providers and Models", path: "/admin/ai", anyOf: ["ai.providers.manage"], module: 6 },
      { n: 21, label: "Audit log", path: "/admin/audit", anyOf: ["audit.read"], module: 1 },
      { n: 21, label: "Platform health", path: "/admin/health", anyOf: ["dashboard.read"], module: 1 },
      { n: 21, label: "Settings", path: "/admin/settings", anyOf: ["settings.manage"], module: 2 },
    ],
  },
];

export function allowed(item: NavItem, permissions: string[]): boolean {
  return item.anyOf.some((p) => permissions.includes(p));
}

export function visibleNav(permissions: string[]): NavItem[] {
  return NAV.filter((i) => allowed(i, permissions)).map((i) =>
    i.children ? { ...i, children: i.children.filter((c) => allowed(c, permissions)) } : i,
  );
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
