import pytest

from cybersentinel import rbac

from .conftest import H

# Design section 17, "Key permissions": (permission, role) pairs that must hold, and must not.
EXPECTED = {
    "incidents.read": {"soc_analyst", "soc_lead", "customer_admin", "customer_analyst", "customer_viewer"},
    "incidents.write": {"soc_analyst", "soc_lead", "customer_admin", "customer_analyst"},
    "ai.investigate": {"soc_analyst", "soc_lead", "customer_admin", "customer_analyst"},
    "ai.providers.manage": {"platform_admin", "ai_admin"},
    "ai.policy.external.propose": {"platform_admin", "soc_lead"},
    "ai.policy.external.approve": {"customer_admin"},
    "ai.models.approve": {"platform_admin", "soc_lead", "ai_admin"},
    "response.request": {"soc_analyst", "soc_lead", "customer_admin", "customer_analyst"},
    "response.approve": {"soc_lead", "customer_admin"},
    "connectors.manage": {"platform_admin"},
    "assessments.run": {"platform_admin", "soc_analyst", "soc_lead", "customer_admin"},
    "audit.read": {"platform_admin", "soc_lead", "customer_admin", "customer_viewer"},
    "users.manage": {"platform_admin"},
    "users.manage.customer": {"customer_admin"},
}


@pytest.mark.parametrize("perm", sorted(EXPECTED))
def test_permission_matrix_matches_design(perm):
    holders = {code for code, role in rbac.ROLES.items() if perm in role.permissions}
    assert holders == EXPECTED[perm]


def test_platform_admin_has_no_incident_data_by_default():
    assert "incidents.read" not in rbac.ROLES["platform_admin"].permissions


# Route x role matrix for module 1 endpoints: who gets 200 and who gets 403.
ROUTES = [
    ("GET", "/api/v1/dashboard/health", None),
    ("GET", "/api/v1/dashboard/overview", None),
    ("GET", "/api/v1/admin/users", {"users.manage", "users.manage.customer"}),
    ("GET", "/api/v1/admin/roles", {"users.manage", "users.manage.customer"}),
    ("GET", "/api/v1/admin/audit", {"audit.read"}),
    ("GET", "/api/v1/admin/audit/verify", {"audit.read"}),
]


@pytest.mark.parametrize("role", sorted(rbac.ROLES))
@pytest.mark.parametrize("method,path,needs", ROUTES)
def test_route_matrix(client, login_as, role, method, path, needs):
    login_as([role])
    r = client.request(method, path, headers=H)
    allowed = needs is None or bool(rbac.ROLES[role].permissions & needs)
    assert r.status_code == (200 if allowed else 403), (role, path, r.text)


def test_denials_are_audited(client, login_as, db):
    from cybersentinel.models import AuditLog
    login_as(["customer_viewer"])
    assert client.get("/api/v1/admin/users").status_code == 403
    row = db.query(AuditLog).filter(AuditLog.action == "authz.denied").one()
    assert row.outcome == "denied" and row.details["path"] == "/api/v1/admin/users"


def test_unauthenticated_gets_401(client):
    assert client.get("/api/v1/admin/users").status_code == 401
    assert client.get("/api/v1/dashboard/health").status_code == 401


def test_overview_has_no_invented_data(client, login_as):
    login_as(["platform_admin"])
    r = client.get("/api/v1/dashboard/overview")
    assert r.status_code == 200
    body = r.json()
    assert body["incidents_visible"] is False
    kpis = {k["key"]: k["value"] for k in body["kpis"]}
    # No SOC data source yet: these must be null, not zero or sample numbers.
    assert kpis["open_incidents"] is None and kpis["alerts_24h"] is None and kpis["endpoints"] is None
    assert kpis["sessions"] == 1
    assert all(s["status"] == "not_connected" for s in body["sources"])
    assert body["incidents"] == [] and body["threat_feed"] == [] and body["severity"] is None
    assert len(body["console_activity"]["points"]) == 24
    assert sum(pt["value"] for pt in body["console_activity"]["points"]) == 1


def test_overview_counts_failed_sign_ins(client, login_as):
    from .conftest import H
    client.post("/api/v1/auth/login", json={"username": "ghost", "password": "x"}, headers=H)
    login_as(["soc_analyst"])
    body = client.get("/api/v1/dashboard/overview").json()
    assert body["incidents_visible"] is True
    assert {k["key"]: k["value"] for k in body["kpis"]}["console_failures"] == 1
