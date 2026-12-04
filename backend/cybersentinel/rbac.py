"""Role and permission catalogue (design section 17). The code is the source of truth; the
database copy in core.roles / core.permissions is synced at start-up for reporting and the UI.

Authorisation is deny by default: every API route must declare a permission (or be listed in
PUBLIC_ROUTES / SESSION_ONLY_ROUTES), and tests/test_route_permissions.py enforces that.
"""

from dataclasses import dataclass

PROVIDER = "provider"   # the service provider's SOC staff
CUSTOMER = "customer"   # the customer's own staff

PERMISSIONS: dict[str, str] = {
    "dashboard.read": "View the overview and platform health",
    "incidents.read": "View incidents, detections and events",
    "incidents.write": "Update incidents, add evidence and comments",
    "events.search": "Search normalised events",
    "hunts.run": "Run threat hunts",
    "ai.investigate": "Start AI investigations",
    "ai.providers.manage": "Manage AI providers, keys, budgets and local models",
    "ai.routing.manage": "Change AI routing rules",
    "ai.policy.external.propose": "Propose enabling external AI or new data categories",
    "ai.policy.external.approve": "Approve external AI and the data categories that may leave the deployment",
    "ai.models.approve": "Approve model versions (not one's own request)",
    "response.request": "Request a response action",
    "response.approve": "Approve or reject response actions",
    "connectors.manage": "Configure connectors and integrations",
    "detections.manage": "Create and tune detection rules",
    "assessments.run": "Run assessments",
    "assessments.read": "View assessment results",
    "reports.read": "View and download reports",
    "audit.read": "Read the audit log",
    "users.manage": "Manage all users and roles",
    "users.manage.customer": "Manage customer users only",
    "settings.manage": "Change platform settings",
}


@dataclass(frozen=True)
class Role:
    code: str
    name: str
    org: str
    description: str
    permissions: frozenset[str]


def _role(code: str, name: str, org: str, description: str, perms: set[str]) -> Role:
    unknown = perms - PERMISSIONS.keys()
    if unknown:
        raise ValueError(f"unknown permissions for {code}: {sorted(unknown)}")
    return Role(code, name, org, description, frozenset(perms))


_ANALYST = {
    "dashboard.read", "incidents.read", "incidents.write", "events.search", "hunts.run",
    "ai.investigate", "response.request", "assessments.run", "assessments.read", "reports.read",
}

ROLES: dict[str, Role] = {r.code: r for r in [
    _role("platform_admin", "Platform Administrator", PROVIDER,
          "Platform configuration, connectors, users and AI providers; no incident data by default",
          {"dashboard.read", "ai.providers.manage", "ai.policy.external.propose", "ai.models.approve",
           "connectors.manage", "assessments.run", "assessments.read", "audit.read", "users.manage",
           "settings.manage"}),
    _role("soc_analyst", "SOC Analyst", PROVIDER,
          "Investigate incidents, run hunts and AI investigations, propose responses", set(_ANALYST)),
    _role("soc_lead", "SOC Lead", PROVIDER,
          "Analyst rights plus response approval, rule tuning and AI routing approval",
          _ANALYST | {"response.approve", "detections.manage", "ai.policy.external.propose",
                      "ai.models.approve", "ai.routing.manage", "audit.read"}),
    _role("ai_admin", "AI Administrator", PROVIDER,
          "Manage AI providers, models, lifecycle approvals and routing; held together with Admin or Lead",
          {"dashboard.read", "ai.providers.manage", "ai.models.approve", "ai.routing.manage"}),
    _role("customer_admin", "Customer Administrator", CUSTOMER,
          "Manage customer users, AI consent and data categories, approve responses for their estate",
          (_ANALYST - {"hunts.run"}) | {"response.approve", "ai.policy.external.approve", "audit.read",
                                       "users.manage.customer"}),
    _role("customer_analyst", "Customer Security Analyst", CUSTOMER,
          "Investigate and comment, view assessments, propose responses",
          {"dashboard.read", "incidents.read", "incidents.write", "events.search", "ai.investigate",
           "response.request", "assessments.read", "reports.read"}),
    _role("customer_viewer", "Customer Viewer / Auditor", CUSTOMER,
          "Read dashboards, reports and audit logs",
          {"dashboard.read", "incidents.read", "assessments.read", "reports.read", "audit.read"}),
]}


def permissions_for(role_codes: list[str] | set[str]) -> set[str]:
    perms: set[str] = set()
    for code in role_codes:
        role = ROLES.get(code)
        if role:
            perms |= role.permissions
    return perms


def roles_allowed_for_org(org: str) -> set[str]:
    return {r.code for r in ROLES.values() if r.org == org}
