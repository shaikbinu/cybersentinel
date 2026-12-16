# ruff: noqa: E501
"""Compliance: ISO 27001 Annex A mapping from findings and platform evidence."""

from datetime import UTC, datetime, timedelta

from cybersentinel import compliance
from cybersentinel.models import ConnectorStatus, FeedStatus

NOW = datetime.now(UTC)


def _by_id(result):
    return {c["id"]: c for c in result["controls"]}


def test_unknown_until_sources_are_connected(db):
    r = _by_id(compliance.assess(db, findings=[]))
    assert r["A.8.5"]["state"] == "unknown"           # Microsoft 365 not connected
    assert r["A.8.13"]["state"] == "unknown"          # Veeam not connected
    assert r["A.5.28"]["state"] == "met"              # the audit log always exists
    assert r["A.5.24"]["state"] == "met"              # escalation timers are on by default


def test_findings_map_to_controls(db):
    for name in ("m365", "wazuh", "sentinelone"):
        db.add(ConnectorStatus(name=name, last_success=NOW - timedelta(minutes=5), detail={}))
    db.add(ConnectorStatus(name="fortigate", last_success=NOW - timedelta(days=3), detail={}))
    db.add(FeedStatus(source="kev", last_success=NOW - timedelta(hours=3), items_total=1))
    db.commit()
    findings = [
        {"code": "PS-05", "severity": "high", "title": "2 administrator(s) not registered for MFA", "link": "/identity"},
        {"code": "VU-02", "severity": "medium", "title": "3 critical vulnerabilities", "link": "/vulnerabilities"},
    ]
    res = compliance.assess(db, findings=findings)
    r = _by_id(res)
    assert r["A.8.2"]["state"] == "gap" and r["A.8.2"]["findings"][0]["code"] == "PS-05"
    assert r["A.8.5"]["state"] == "gap"
    assert r["A.8.8"]["state"] == "partial"
    assert r["A.8.7"]["state"] == "met"
    assert r["A.5.7"]["state"] == "met"
    assert r["A.8.15"]["state"] == "gap" and "FortiGate" in r["A.8.15"]["evidence"]
    assert res["counts"]["gap"] >= 3 and 0 <= res["score"] <= 100
    assert sum(res["counts"].values()) == len(compliance.CONTROLS)


def test_api(db, client, login_as):
    login_as(["soc_analyst"])
    r = client.get("/api/v1/compliance/iso27001")
    assert r.status_code == 200, r.text
    assert r.json()["standard"] == "ISO/IEC 27001:2022" and len(r.json()["controls"]) == len(compliance.CONTROLS)
    login_as(["platform_admin"])
    assert client.get("/api/v1/compliance/iso27001").status_code == 200       # holds assessments.read
