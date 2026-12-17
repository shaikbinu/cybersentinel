# ruff: noqa: E501
"""Security Validation: ATT&CK coverage from connected sources and tagged alerts."""

from datetime import UTC, datetime, timedelta

from cybersentinel import coverage
from cybersentinel.models import Alert, ConnectorStatus

NOW = datetime.now(UTC)


def _by_id(res):
    return {t["id"]: t for t in res["techniques"]}


def test_everything_blind_before_sources(db):
    res = coverage.assess(db)
    assert res["counts"]["detected"] == 0 and res["counts"]["covered"] == 0
    assert res["counts"]["blind"] == len(coverage.TECHNIQUES) and res["visibility"] == 0
    assert res["best_next"]["closes"] > 0


def test_detected_covered_and_blind(db):
    db.add(ConnectorStatus(name="wazuh", last_success=NOW - timedelta(minutes=2), detail={}))
    db.add(ConnectorStatus(name="clear_ndr", last_success=NOW - timedelta(days=5), detail={}))       # stale: not counted
    db.add(Alert(source="wazuh", external_id="c1", ts=NOW - timedelta(days=2), severity="high", level=12, rule_id="92057",
                 rule_description="Encoded PowerShell", rule_groups=["sysmon"], mitre_ids=["T1059.001"], mitre_tactics=[],
                 agent_name="PC-1", raw={}))
    db.add(Alert(source="wazuh", external_id="c2", ts=NOW - timedelta(days=200), severity="high", level=10, rule_id="5712",
                 rule_description="Old brute force", rule_groups=[], mitre_ids=["T1110"], mitre_tactics=[], agent_name="DC", raw={}))
    db.commit()
    res = coverage.assess(db)
    t = _by_id(res)
    assert t["T1059.001"]["state"] == "detected" and t["T1059.001"]["alerts"] == 1
    assert t["T1059"]["state"] == "detected" and t["T1059"]["seen_by"] == ["wazuh"]     # sub-technique counts for the parent
    assert t["T1110"]["state"] == "covered"            # Wazuh connected; the only alert is older than 90 days
    assert t["T1003"]["state"] == "covered" and "Sysmon" in t["T1003"]["connected"]    # Sysmon events reach Wazuh
    assert t["T1570"]["state"] == "blind" and t["T1570"]["missing"] == ["Clear NDR"]
    assert "Encoded or hidden PowerShell" in t["T1059.001"]["hunts"]
    assert set(res["connected"]) == {"Wazuh", "Sysmon"}
    assert sum(res["counts"].values()) == len(coverage.TECHNIQUES)
    assert t["T1059.001"]["url"] == "https://attack.mitre.org/techniques/T1059/001/"


def test_api(client, login_as):
    login_as(["customer_viewer"])
    r = client.get("/api/v1/validation/coverage")
    assert r.status_code == 200, r.text
    assert len(r.json()["techniques"]) == len(coverage.TECHNIQUES)
    login_as(["ai_admin"])
    assert client.get("/api/v1/validation/coverage").status_code == 403
