# ruff: noqa: E501
"""Cloud security: Microsoft Azure (Resource Manager) and Oracle Cloud (signed REST), both read-only, with one shape."""

import base64
import json
import re
import urllib.parse
from datetime import UTC, datetime, timedelta

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from cybersentinel import cloud, cloud_azure, cloud_oci, providers, sources
from cybersentinel import integrations as ig
from cybersentinel.errors import Problem
from cybersentinel.models import ConnectorStatus, Integration
from cybersentinel.routers import integrations as ri

NOW = datetime(2026, 12, 15, 8, 0, tzinfo=UTC)
S1, S2 = "0a1b2c3d-1111-2222-3333-444455556666", "0a1b2c3d-1111-2222-3333-444455557777"
AZ = {"tenant_id": "11111111-2222-3333-4444-555555555555", "client_id": "99999999-8888-7777-6666-555555555555"}


def _j(doc, status=200):
    return status, json.dumps(doc).encode()


NET = f"/subscriptions/{S1}/resourceGroups/rg/providers/Microsoft.Network"


def _rule(name, access, priority, source, ports):
    many = isinstance(ports, list)
    return {"name": name, "properties": {"direction": "Inbound", "access": access, "priority": priority, "protocol": "Tcp", "sourceAddressPrefix": source,
                                         "destinationPortRanges" if many else "destinationPortRange": ports}}


def _signins():
    def row(user, code, ip, country="AE"):
        return {"userPrincipalName": user, "ipAddress": ip, "createdDateTime": "2026-12-15T07:30:00Z", "status": {"errorCode": code}, "location": {"countryOrRegion": country}}
    guessing = [row("CEO@example.com", 50126, "203.0.113.9")] * 11 + [row("ceo@example.com", 50053, "203.0.113.9")]
    spray = [row(f"u{i}@example.com", 50126, "198.51.100.50", "NL") for i in range(5)] * 2
    known = [row("cfo@example.com", 50126, "192.0.2.77")] * 5 + [row("cfo@example.com", 50074, "192.0.2.77")]
    return guessing + spray + known


def _activity():
    def ev(op, status, caller, corr, resource, hours, sub="", ip=None):
        return {"operationName": {"value": op}, "status": {"value": status}, "subStatus": {"value": sub}, "caller": caller, "correlationId": corr,
                "resourceId": resource, "httpRequest": {"clientIpAddress": ip} if ip else None,
                "eventTimestamp": (NOW - timedelta(hours=hours)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z")}
    grant = ev("Microsoft.Authorization/roleAssignments/write", "Succeeded", "admin@example.com", "c1", f"/subscriptions/{S1}/providers/Microsoft.Authorization/roleAssignments/abc", 2, ip="198.51.100.7")
    return [grant, grant, {**grant, "status": {"value": "Started"}},
            ev("Microsoft.Compute/virtualMachines/runCommand/action", "Succeeded", "ops@example.com", "c2", f"{NET[:-17]}Microsoft.Compute/virtualMachines/vm-web-01", 1),
            ev("Microsoft.Compute/virtualMachines/start/action", "Succeeded", "ops@example.com", "c3", "vm", 1),
            *[ev("Microsoft.Compute/virtualMachines/delete", "Failed", "intern@example.com", f"d{i}", "vm", 3, sub="Forbidden") for i in range(10)]]


def azure_http(calls: list, deny: tuple = (), login: int = 200, graph: int = 200):
    def assessment(name, code, sev):
        return {"properties": {"displayName": name, "status": {"code": code}, "metadata": {"severity": sev}}}

    def http(method, url, headers=None, body=None, max_bytes=0):
        u = urllib.parse.urlsplit(url)
        calls.append((method, u.netloc, u.path))
        if u.netloc == "login.microsoftonline.com":
            assert method == "POST"
            for_graph = b"scope=https%3A%2F%2Fgraph.microsoft.com%2F.default" in body
            assert for_graph or b"scope=https%3A%2F%2Fmanagement.azure.com%2F.default" in body
            return _j({"access_token": "gtok" if for_graph else "tok", "expires_in": 3600} if login == 200 else {"error": "invalid_client"}, login)
        if u.netloc == "graph.microsoft.com":       # optional: sign-in failures of the tenant, with its own token
            q = urllib.parse.parse_qs(u.query)
            assert method == "GET" and u.path == "/v1.0/auditLogs/signIns" and headers["Authorization"] == "Bearer gtok"
            assert q["$filter"][0].endswith("and status/errorCode ne 0") and q["$filter"][0].startswith("createdDateTime ge 2026-12-1")
            if graph != 200:
                return _j({"error": {"code": "Authentication_RequestFromNonPremiumTenantOrB2CTenant"}}, graph)
            return _j({"value": _signins()})
        assert u.netloc == "management.azure.com" and headers["Authorization"] == "Bearer tok", url
        if any(d in u.path for d in deny):
            return _j({"error": {"code": "AuthorizationFailed", "message": "no"}}, 403)
        if u.path.endswith("/networkSecurityGroups"):
            return _j({"value": [
                {"id": f"{NET}/networkSecurityGroups/nsg-web", "name": "nsg-web", "properties": {"networkInterfaces": [{"id": f"{NET}/networkInterfaces/nic-web"}], "securityRules": [
                    _rule("deny-sql", "Deny", 100, "Internet", "1433"), _rule("allow-rdp", "Allow", 300, "*", "3389"),
                    _rule("allow-ssh-office", "Allow", 310, "203.0.113.0/24", "22"), _rule("allow-many", "Allow", 400, "0.0.0.0/0", ["1000-2000", "443"])]}},
                {"id": f"{NET}/networkSecurityGroups/nsg-subnet", "name": "nsg-subnet", "properties": {"subnets": [{"id": f"{NET}/virtualNetworks/vnet/subnets/a"}], "securityRules": [
                    _rule("allow-rdp-only", "Allow", 200, "*", "3389")]}},
                {"id": f"{NET}/networkSecurityGroups/nsg-unused", "name": "nsg-unused", "properties": {"securityRules": [_rule("any-any", "Allow", 100, "*", "*")]}}]})
        if u.path.endswith("/networkInterfaces"):
            def nic(name, pip=None, nsg=None, subnet="a", vm=None):
                conf = {"subnet": {"id": f"{NET}/virtualNetworks/vnet/subnets/{subnet}"}, **({"publicIPAddress": {"id": f"{NET}/publicIPAddresses/{pip}"}} if pip else {})}
                return {"id": f"{NET}/networkInterfaces/{name}", "name": name, "properties": {
                    "ipConfigurations": [{"properties": conf}], **({"networkSecurityGroup": {"id": f"{NET}/networkSecurityGroups/{nsg}"}} if nsg else {}),
                    **({"virtualMachine": {"id": f"{NET[:-17]}Microsoft.Compute/virtualMachines/{vm}"}} if vm else {})}}
            # nic-web: its own group opens RDP and Oracle DB, the subnet's group only RDP; nic-db has no public address; nic-app has no group
            return _j({"value": [nic("nic-web", "pip-web", "nsg-web", vm="vm-web-01"), nic("nic-db", None, "nsg-web", vm="vm-db-01"), nic("nic-app", "pip-app", subnet="b")]})
        if u.path.endswith("/publicIPAddresses"):
            return _j({"value": [{"id": f"{NET}/publicIPAddresses/pip-web", "properties": {"ipAddress": "20.1.2.3"}},
                                 {"id": f"{NET}/publicIPAddresses/pip-app", "properties": {"ipAddress": "20.1.2.4"}}]})
        if u.path.endswith("/policyStates/latest/summarize"):
            assert method == "POST"
            auth = f"/subscriptions/{S1}/providers/Microsoft.Authorization/policyAssignments"
            return _j({"value": [{"results": {"nonCompliantResources": 7, "nonCompliantPolicies": 3}, "policyAssignments": [
                {"policyAssignmentId": f"{auth}/SecurityCenterBuiltIn", "results": {"nonCompliantResources": 7, "nonCompliantPolicies": 3}},
                {"policyAssignmentId": f"{auth}/allowed-locations", "results": {"nonCompliantResources": 0, "nonCompliantPolicies": 0}}]}]})
        if u.path.endswith("/regulatoryComplianceStandards"):
            return _j({"value": [{"name": "Microsoft-cloud-security-benchmark", "properties": {"state": "Failed", "passedControls": 20, "failedControls": 12}},
                                 {"name": "PCI-DSS-4", "properties": {"state": "Unsupported"}}]})
        if u.path.endswith("/eventtypes/management/values"):
            assert urllib.parse.parse_qs(u.query)["$filter"][0].startswith("eventTimestamp ge '2026-12-1")
            return _j({"value": _activity()})
        if u.path == "/subscriptions":
            return _j({"value": [{"subscriptionId": S1, "displayName": "Production", "state": "Enabled"},
                                 {"subscriptionId": S2, "displayName": "Old", "state": "Disabled"}]})
        assert u.path.startswith(f"/subscriptions/{S1}/providers/"), url    # the disabled subscription is never read
        if u.path.endswith("/secureScores"):
            return _j({"value": [{"name": "ascScore", "properties": {"score": {"current": 25, "max": 40, "percentage": 0.625}}}]})
        if u.path.endswith("/secureScoreControls"):
            return _j({"value": [{"properties": {"displayName": "Enable MFA", "score": {"current": 0, "max": 10}, "unhealthyResourceCount": 4}},
                                 {"properties": {"displayName": "Done", "score": {"current": 5, "max": 5}, "unhealthyResourceCount": 0}}]})
        if u.path.endswith("/assessments"):
            if "skiptoken" in u.query:
                return _j({"value": [assessment("Storage accounts should restrict network access", "Unhealthy", "Medium")] * 2})
            return _j({"value": [assessment("MFA should be enabled on accounts with owner permissions", "Unhealthy", "High")] * 4
                       + [assessment("Disks should be encrypted", "Healthy", "High")],
                       "nextLink": f"{cloud_azure.ARM}{u.path}?api-version=2021-06-01&$skiptoken=x"})
        if u.path.endswith("/pricings"):
            return _j({"value": [{"name": "VirtualMachines", "properties": {"pricingTier": "Free"}},
                                 {"name": "StorageAccounts", "properties": {"pricingTier": "Standard", "subPlan": "DefenderForStorageV2"}},
                                 {"name": "KubernetesService", "properties": {"pricingTier": "Free", "deprecated": True}}]})
        if u.path.endswith("/alerts"):
            def alert(name, status, days, sev="High"):
                return {"name": name, "properties": {"alertDisplayName": "Suspicious authentication activity", "severity": sev, "status": status,
                                                     "timeGeneratedUtc": (NOW - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%S.1234567Z"),
                                                     "compromisedEntity": "vm-web-01", "alertUri": "https://portal.azure.com/#blade/x", "description": "Many failed sign-ins."}}
            return _j({"value": [alert("a1", "Active", 1), alert("a2", "Resolved", 1), alert("a3", "Active", 60)]})
        if u.path.endswith("/Microsoft.CostManagement/query"):
            assert method == "POST"
            q = json.loads(body)
            if q["timeframe"] == "MonthToDate":
                return _j({"properties": {"columns": [{"name": "Cost"}, {"name": "ServiceName"}, {"name": "Currency"}],
                                          "rows": [[400.0, "Virtual Machines", "USD"], [240.0, "Storage", "USD"]]}})
            # last month and the days are asked with explicit dates ("TheLastMonth" is refused for some subscription types)
            assert q["timeframe"] == "Custom" and q["timePeriod"]["from"] == "2026-11-01T00:00:00+00:00" and q["dataset"]["granularity"] == "Daily"
            return _j({"properties": {"columns": [{"name": "Cost"}, {"name": "UsageDate"}, {"name": "Currency"}],
                                      "rows": [[500.0, 20261110, "USD"], [400.0, 20261120, "USD"], [300.0, 20261201, "USD"], [340.0, "2026-12-02T00:00:00", "USD"]]}})
        if u.path.endswith("/Microsoft.Advisor/recommendations"):
            return _j({"value": [
                {"properties": {"category": "Cost", "impact": "High", "impactedValue": "vm-test-02", "shortDescription": {"problem": "Right-size or shut down underutilized virtual machines"},
                                "extendedProperties": {"annualSavingsAmount": "480", "savingsCurrency": "USD", "displaySKU": "Standard_D2s_v3", "location": "uaenorth", "term": "P3Y", "displayQty": "2"}}},
                {"properties": {"category": "Cost", "impact": "High", "impactedValue": S1, "shortDescription": {"problem": "Consider virtual machine reserved instance"},
                                "extendedProperties": {"annualSavingsAmount": "120", "savingsCurrency": "USD"}}},
                {"properties": {"category": "Security", "impact": "Medium", "impactedValue": "kv-1", "shortDescription": {"problem": "Enable soft delete"}}}]})
        raise AssertionError(f"unexpected request {method} {url}")
    return http


def test_azure_snapshot_reads_only_the_enabled_subscription():
    calls: list = []
    snap = cloud_azure.collect({"client_secret": "s3cret"}, AZ, azure_http(calls), NOW)
    assert snap["accounts"] == [{"id": S1, "name": "Production", "state": "Enabled"}, {"id": S2, "name": "Old", "state": "Disabled"}]
    assert snap["score"] == {"percent": 62.5, "current": 25.0, "max": 40.0, "label": None}
    assert snap["controls"] == [{"name": "Enable MFA", "current": 0.0, "max": 10.0, "unhealthy": 4}]
    assert [(r["name"][:3], r["severity"], r["resources"]) for r in snap["recommendations"]] == [("MFA", "high", 4), ("Sto", "medium", 2)]
    assert snap["rec_counts"] == {"high": 1, "medium": 1}
    assert snap["plans"] == [{"account": "Production", "name": "Servers", "on": False, "tier": "Free"},
                             {"account": "Production", "name": "Storage", "on": True, "tier": "Standard (DefenderForStorageV2)"}]
    assert [a["id"] for a in snap["alerts"]] == ["a1"] and snap["alerts"][0]["url"].startswith("https://portal.azure.com/")
    assert snap["cost"] == {"currency": "USD", "month_to_date": 640.0, "last_month": 900.0,
                            "by_service": [{"name": "Virtual Machines", "amount": 400.0}, {"name": "Storage", "amount": 240.0}],
                            "daily": [{"d": "2026-11-10", "amount": 500.0}, {"d": "2026-11-20", "amount": 400.0},
                                      {"d": "2026-12-01", "amount": 300.0}, {"d": "2026-12-02", "amount": 340.0}]}
    # a saving whose "resource" is only the subscription ID shows no resource; size, region and term become the detail
    assert [(s["resource"], s["detail"], s["saving"], s["period"]) for s in snap["savings"]] == [
        ("vm-test-02", "Standard_D2s_v3, uaenorth, 3-year term, quantity 2", 480.0, "year"), (None, None, 120.0, "year")]
    assert snap["advisor_counts"] == {"Cost": 2, "Security": 1} and snap["missing"] == []
    # read-only: only the sign-in, Resource Manager and Graph hosts; the only POSTs are the token and two queries
    assert {c[1] for c in calls} == set(cloud_azure.HOSTS)
    assert {c[2].rsplit("/", 1)[-1] for c in calls if c[0] == "POST"} == {"token", "query", "summarize"}


def test_azure_checks_that_need_no_paid_plan():
    snap = cloud_azure.collect({"client_secret": "s3cret"}, AZ, azure_http([]), NOW)
    # network: the machine is exposed only on the port that both its own group and its subnet's group allow.
    # SQL Server is closed by a deny rule with a lower priority number; a narrower source is not "the internet".
    net = snap["network"]
    assert net["exposed"] == [{"vm": "vm-web-01", "ip": "20.1.2.3", "ports": ["RDP (3389)"], "account": "Production"}]
    assert (net["nsgs"], net["public"]) == (3, 2)
    assert [(r["nsg"], r["rule"], r["ports"], r["attached"]) for r in net["rules"]] == [
        ("nsg-web", "allow-rdp", ["RDP (3389)"], 1), ("nsg-web", "allow-many", ["Oracle DB (1521)"], 1),
        ("nsg-subnet", "allow-rdp-only", ["RDP (3389)"], 1), ("nsg-unused", "any-any", ["all ports"], 0)]
    assert snap["policy"] == {"resources": 7, "policies": 3,
                              "assignments": [{"name": "SecurityCenterBuiltIn", "resources": 7, "policies": 3, "account": "Production"}],
                              "standards": [{"name": "Microsoft cloud security benchmark", "state": "Failed", "passed": 20, "failed": 12, "account": "Production"}]}
    # activity log: one line per operation (not per status event), worst first; ten refusals for one caller are one line
    assert [(e["what"], e["severity"], e["caller"], e["resource"], e["ip"]) for e in snap["activity"]] == [
        ("Command run on a virtual machine", "high", "ops@example.com", "vm-web-01", None),
        ("10 operations refused for lack of permission", "medium", "intern@example.com", None, None),
        ("Access granted (role assignment)", "medium", "admin@example.com", "abc", "198.51.100.7")]
    sign = snap["signins"]
    assert (sign["available"], sign["failed"], sign["users"]) == (True, 28, 7)
    assert [(a["kind"], a["severity"], a["subject"], a["count"]) for a in sign["attacks"]] == [
        ("guessing", "high", "ceo@example.com", 12), ("spray", "high", "198.51.100.50", 10), ("password_known", "high", "cfo@example.com", 5)]
    assert sign["attacks"][0]["detail"] == "from 1 address(es): 203.0.113.9; locked out 1 time(s)"
    assert sign["attacks"][1]["title"] == "Password spray from 198.51.100.50 (NL): 5 accounts tried"
    assert sign["attacks"][2]["title"].startswith("The right password for cfo@example.com was entered from 192.0.2.77 after 5 wrong ones")
    assert snap["missing"] == []

    # a tenant without the licence or the permission: said on the page, not reported as a failed part
    snap = cloud_azure.collect({"client_secret": "s3cret"}, AZ, azure_http([], graph=403), NOW)
    assert snap["signins"]["available"] is False and "no Entra ID P1 or P2 licence" in snap["signins"]["why"] and snap["missing"] == []
    # a missing role on one of the new parts skips only that part
    snap = cloud_azure.collect({"client_secret": "s3cret"}, AZ, azure_http([], deny=("Microsoft.Network",)), NOW)
    assert snap["network"] is None and snap["policy"]["resources"] == 7 and snap["score"]["percent"] == 62.5
    assert snap["missing"] == ["network rules (Production): not allowed (AuthorizationFailed): the app is missing a role here"]


def test_azure_limits_to_named_subscriptions_and_reports_bad_sign_in():
    with pytest.raises(providers.ServiceError, match="no enabled subscription"):
        cloud_azure.collect({"client_secret": "s"}, {**AZ, "subscriptions": S2}, azure_http([]), NOW)
    with pytest.raises(providers.ServiceError, match="refused the app sign-in \\(invalid_client\\)"):
        cloud_azure.collect({"client_secret": "s"}, AZ, azure_http([], login=401), NOW)
    with pytest.raises(providers.ServiceError, match="enter the tenant ID"):
        cloud_azure.collect({}, AZ, azure_http([]), NOW)


def test_run_keeps_last_values_of_a_part_that_fails_and_feeds_the_alerts_page(db, client, login_as):
    db.add(Integration(name="azure", template="azure", enabled=True, settings=AZ, secret_fields=[], updated_at=NOW, updated_by="t"))
    db.commit()
    msg = cloud.run(db, "azure", "azure", {"client_secret": "s"}, AZ, azure_http([]), NOW)
    assert msg == "2 account(s), score 62.5%, 1 active alert(s), 2 open recommendation(s)"

    # next day the app loses Cost Management Reader: cost keeps yesterday's figures and the page says so
    cloud.run(db, "azure", "azure", {"client_secret": "s"}, AZ, azure_http([], deny=("CostManagement",)), NOW + timedelta(days=1))
    detail = db.get(ConnectorStatus, "azure").detail
    snap = detail["snapshot"]
    assert snap["stale"] == ["cost"] and snap["cost"]["month_to_date"] == 640.0
    assert snap["missing"] == ["cost this month (Production): not allowed (AuthorizationFailed): the app is missing a role here"]
    assert detail["history"] == [{"d": "2026-12-15", "p": 62.5}, {"d": "2026-12-16", "p": 62.5}]

    # a failed sign-in keeps the whole last snapshot and records the error
    with pytest.raises(providers.ServiceError):
        cloud.run(db, "azure", "azure", {"client_secret": "s"}, AZ, azure_http([], login=401), NOW + timedelta(days=2))
    row = db.get(ConnectorStatus, "azure")
    assert "invalid_client" in row.last_error and row.detail["snapshot"]["score"]["percent"] == 62.5

    found = {f["code"]: f for f in cloud.findings(db)}
    assert found["AZ-01"]["severity"] == "high" and found["AZ-01"]["subject"] == "vm-web-01"
    assert found["AZ-02"]["title"] == "1 high-severity security recommendation(s) open in Microsoft Azure, on 4 resource(s)"
    assert found["AZ-03"]["severity"] == "low" and "Servers" in found["AZ-03"]["title"] and "Storage" not in found["AZ-03"]["title"]
    assert found["AZ-04"]["severity"] == "high" and found["AZ-04"]["title"] == "vm-web-01 (20.1.2.3) can be reached from the internet on RDP (3389)"
    assert found["AZ-06"]["title"] == "7 resource(s) do not comply with the policies assigned in Microsoft Azure"
    titles = {(f["code"], f["severity"], f["title"]) for f in cloud.findings(db)}
    assert ("AZ-05", "high", "Microsoft Azure: Command run on a virtual machine, on vm-web-01") in titles
    assert ("AZ-05", "medium", "Microsoft Azure: Access granted (role assignment), on abc") in titles
    assert ("AZ-07", "high", "Password spray from 198.51.100.50 (NL): 5 accounts tried") in titles
    assert sum(code == "AZ-07" for code, _, _ in titles) == 3

    login_as(["soc_analyst"])
    body = client.get("/api/v1/cloud/azure/summary").json()
    assert body["configured"] is True and body["enabled"] is True and body["snapshot"]["score"]["percent"] == 62.5
    assert any(f["code"] == "AZ-01" and f["link"] == "/cloud/azure" for f in client.get("/api/v1/alerts/queue").json()["findings"])
    assert client.get("/api/v1/cloud/oracle/summary").json() == {"provider": "oci", "label": "Oracle Cloud", "configured": False}
    assert client.get("/api/v1/cloud/aws/summary").status_code == 404
    login_as(["ai_admin"])
    assert client.get("/api/v1/cloud/azure/summary").status_code == 403


# -- Oracle Cloud -------------------------------------------------------------------------------------------------------

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
KEY_PEM = KEY.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()).decode()
TEN, USER = "ocid1.tenancy.oc1.." + "a" * 60, "ocid1.user.oc1.." + "b" * 60
FP = ":".join(["ab"] * 16)
OC = {"tenancy": TEN, "user": USER, "fingerprint": FP, "region": "me-dubai-1"}
OC_CREDS = {"private_key": " ".join(KEY_PEM.split())}      # as it arrives from a one-line field: no line breaks


def oci_http(calls: list, guard: str = "ENABLED", deny: tuple = ()):
    def problem(pid, rule, risk, detector, resource):
        return {"id": pid, "detectorRuleId": rule, "riskLevel": risk, "detectorId": detector, "resourceName": resource, "resourceType": "Bucket",
                "region": "me-dubai-1", "timeLastDetected": "2026-12-14T10:00:00Z", "labels": ["CIS_OCI_V1.1"]}

    def http(method, url, headers=None, body=None, max_bytes=0):
        u = urllib.parse.urlsplit(url)
        calls.append((method, u.netloc, u.path, body))
        # every request carries a valid OCI signature over the request line, host and date (and the body for POST)
        m = re.search(r'keyId="([^"]+)",algorithm="rsa-sha256",headers="([^"]+)",signature="([^"]+)"', headers["Authorization"])
        assert m and m.group(1) == f"{TEN}/{USER}/{FP}"
        names = m.group(2).split()
        assert names[:3] == ["(request-target)", "host", "date"] and ("x-content-sha256" in names) == (method == "POST")
        values = {"(request-target)": f"{method.lower()} {u.path}{'?' + u.query if u.query else ''}", "host": u.netloc, "date": headers["Date"],
                  "x-content-sha256": headers.get("x-content-sha256"), "content-type": headers.get("Content-Type"), "content-length": str(len(body or b""))}
        KEY.public_key().verify(base64.b64decode(m.group(3)), "\n".join(f"{n}: {values[n]}" for n in names).encode(), padding.PKCS1v15(), hashes.SHA256())
        if any(d in u.path for d in deny):
            return 404, json.dumps({"code": "NotAuthorizedOrNotFound", "message": "no"}).encode(), {}
        if u.netloc == "identity.me-dubai-1.oci.oraclecloud.com" and u.path == f"/20160918/tenancies/{TEN}":
            return 200, json.dumps({"name": "acme", "homeRegionKey": "DXB"}).encode(), {}
        if u.netloc == "cloudguard-cp-api.me-dubai-1.oci.oraclecloud.com":
            assert f"compartmentId={TEN}" in u.query
            if u.path == "/20200131/configuration":
                return 200, json.dumps({"status": guard, "reportingRegion": "me-dubai-1"}).encode(), {}
            if u.path == "/20200131/securityScores":
                assert method == "POST" and body == b""
                return 200, json.dumps({"items": [{"securityRating": "GOOD", "securityScore": 72}]}).encode(), {}
            if u.path == "/20200131/problems":
                if "page=p2" in u.query:
                    return 200, json.dumps({"items": [problem("p3", "BUCKET_IS_PUBLIC", "CRITICAL", "IAAS_CONFIGURATION_DETECTOR", "b2"),
                                                      problem("p4", "VCN_HAS_NO_FLOW_LOGS", "MINOR", "IAAS_CONFIGURATION_DETECTOR", "vcn1")]}).encode(), {}
                return 200, json.dumps({"items": [problem("p1", "ROGUE_USER", "HIGH", "IAAS_THREAT_DETECTOR", "user-x"),
                                                  problem("p2", "BUCKET_IS_PUBLIC", "HIGH", "IAAS_CONFIGURATION_DETECTOR", "b1")]}).encode(), {"opc-next-page": "p2"}
        if u.netloc == "usageapi.me-dubai-1.oci.oraclecloud.com" and u.path == "/20200107/usage":
            q = json.loads(body)
            assert q["tenantId"] == TEN and q["timeUsageStarted"] == "2026-11-01T00:00:00.000Z" and q["timeUsageEnded"] == "2026-12-16T00:00:00.000Z"
            def use(service, amount, day):
                return {"service": service, "computedAmount": amount, "currency": "USD", "timeUsageStarted": f"{day}T00:00:00.000Z"}
            return 200, json.dumps({"items": [use("Compute", 50, "2026-12-03"), use("Compute", 30, "2026-12-04"), use("Object Storage", 10, "2026-12-03"),
                                              use("Compute", 200, "2026-11-10"), use("Compute", None, "2026-12-05")]}).encode(), {}
        if u.netloc == "optimizer.me-dubai-1.oci.oraclecloud.com" and u.path == "/20200606/recommendations":
            return 200, json.dumps({"items": [
                {"name": "Downsize underutilized compute instances", "importance": "HIGH", "status": "PENDING", "lifecycleState": "ACTIVE",
                 "estimatedCostSaving": 35.5, "resourceCounts": [{"status": "PENDING", "count": 3}, {"status": "IMPLEMENTED", "count": 1}]},
                {"name": "Dismissed one", "importance": "LOW", "status": "DISMISSED", "lifecycleState": "ACTIVE", "estimatedCostSaving": 99}]}).encode(), {}
        raise AssertionError(f"unexpected request {method} {url}")
    return http


def test_oracle_snapshot_with_signed_requests():
    calls: list = []
    snap = cloud_oci.collect(OC_CREDS, OC, oci_http(calls), NOW)
    assert snap["accounts"] == [{"id": TEN, "name": "acme", "state": "Cloud Guard on"}]
    assert snap["score"] == {"percent": 72.0, "current": None, "max": None, "label": "Good"}
    assert [(a["id"], a["title"], a["severity"], a["resource"]) for a in snap["alerts"]] == [("p1", "Rogue user", "high", "user-x")]
    assert [(r["name"], r["severity"], r["resources"]) for r in snap["recommendations"]] == [("Bucket is public", "critical", 2), ("Vcn has no flow logs", "low", 1)]
    assert snap["plans"] == [{"account": "acme", "name": "Cloud Guard", "on": True, "tier": "me-dubai-1"}]
    assert snap["cost"] == {"currency": "USD", "month_to_date": 90.0, "last_month": 200.0,
                            "by_service": [{"name": "Compute", "amount": 80.0}, {"name": "Object Storage", "amount": 10.0}],
                            "daily": [{"d": "2026-11-10", "amount": 200.0}, {"d": "2026-12-03", "amount": 60.0},
                                      {"d": "2026-12-04", "amount": 30.0}, {"d": "2026-12-05", "amount": 0.0}]}
    assert [(s["title"][:8], s["saving"], s["resource"], s["period"]) for s in snap["savings"]] == [("Downsize", 35.5, "3 resource(s)", "month")]
    assert snap["missing"] == []
    assert {c[1] for c in calls} == set(cloud_oci.hosts(OC))
    assert {c[2] for c in calls if c[0] == "POST"} == {"/20200131/securityScores", "/20200107/usage"}      # read-only POST queries


def test_oracle_missing_policy_skips_that_part_and_cloud_guard_off_is_a_finding(db):
    snap = cloud_oci.collect(OC_CREDS, OC, oci_http([], deny=("/usage", "/recommendations")), NOW)
    assert snap["cost"] is None and snap["savings"] is None and snap["score"]["percent"] == 72.0
    assert [m.split(":")[0] for m in snap["missing"]] == ["cost", "Cloud Advisor"] and "missing a policy" in snap["missing"][0]
    with pytest.raises(providers.ServiceError, match="not allowed or not found"):          # the tenancy call proves the key
        cloud_oci.collect(OC_CREDS, OC, oci_http([], deny=("/tenancies/",)), NOW)

    db.add(Integration(name="oci", template="oci", enabled=True, settings=OC, secret_fields=["private_key"], updated_at=NOW, updated_by="t"))
    db.commit()
    assert cloud.run(db, "oci", "oci", OC_CREDS, OC, oci_http([], guard="DISABLED"), NOW).startswith("1 account(s), score 72%, 1 active alert(s)")
    found = {f["code"]: f for f in cloud.findings(db)}
    assert found["OC-01"]["title"] == "Oracle Cloud security alert: Rogue user" and found["OC-01"]["link"] == "/cloud/oracle"
    assert found["OC-02"]["severity"] == "medium" and "on 2 resource(s)" in found["OC-02"]["title"]
    assert found["OC-03"] == {**found["OC-03"], "severity": "medium", "title": "Cloud Guard is not enabled in the tenancy", "subject": "acme"}


def test_private_key_and_identifiers_are_checked_before_they_are_stored():
    assert cloud_oci.pem(OC_CREDS["private_key"]) == KEY_PEM
    d = "-" * 5        # markers are assembled here so the secret scanner does not take these samples for a key
    for bad in ("not a key", f"{d}BEGIN ENCRYPTED PRIVATE KEY{d} abc {d}END ENCRYPTED PRIVATE KEY{d}", f"{d}BEGIN PRIVATE KEY{d} ab {d}END PRIVATE KEY{d}"):
        with pytest.raises(ValueError):
            cloud_oci.pem(bad)
    oci, azure = ig.BY_NAME["oci"], ig.BY_NAME["azure"]
    stored = ri._validate(oci, {"private_key": KEY_PEM}, vault=True)["private_key"]
    assert "\n" not in stored and cloud_oci.pem(stored) == KEY_PEM
    with pytest.raises(Problem):
        ri._validate(oci, {"private_key": "hello"}, vault=True)
    assert ri._validate(oci, {"tenancy": TEN, "user": USER, "fingerprint": FP.upper(), "region": "ME-Dubai-1"}, vault=False) == OC
    for bad in ({"tenancy": USER}, {"user": "someone"}, {"fingerprint": "ab:cd"}, {"region": "dubai"}):
        with pytest.raises(Problem):
            ri._validate(oci, bad, vault=False)
    assert ri._validate(azure, {"tenant_id": AZ["tenant_id"].upper(), "subscriptions": f"{S1.upper()} , {S2}"}, vault=False) == {"tenant_id": AZ["tenant_id"], "subscriptions": f"{S1}, {S2}"}
    with pytest.raises(Problem):
        ri._validate(azure, {"subscriptions": "prod"}, vault=False)


def test_internet_destinations_and_worker_wiring():
    hosts = ig.hosts_for(ig.BY_NAME["oci"], {**OC, "cloudguard_region": "eu-frankfurt-1"})
    assert hosts == ("identity.me-dubai-1.oci.oraclecloud.com", "cloudguard-cp-api.eu-frankfurt-1.oci.oraclecloud.com",
                     "usageapi.me-dubai-1.oci.oraclecloud.com", "optimizer.me-dubai-1.oci.oraclecloud.com")
    assert ig.hosts_for(ig.BY_NAME["oci"], {}) == () and ig.hosts_for(ig.BY_NAME["azure"], {}) == cloud_azure.HOSTS
    assert all(ig.egress_host_allowed(h) is None for h in (*hosts, *cloud_azure.HOSTS))
    assert {"azure", "oci"} <= set(sources.ALWAYS) and callable(sources._dw_test("azure")) and callable(sources._dw_test("oci"))
