# ruff: noqa: E501
"""Security posture report: areas, scores, grade, priorities, monitoring figures."""

from datetime import UTC, datetime

from cybersentinel import posture
from cybersentinel.models import AuditLog, ConnectorStatus, Incident


def test_scoring_and_grades():
    assert posture.area_score(0) == 100 and posture.area_score(40) == 50
    assert posture.grade(92) == ("A", "Strong") and posture.grade(61) == ("C", "Fair") and posture.grade(10) == ("F", "Critical")


def test_report_lists_areas_incidents_and_unmonitored_gaps(db, client, login_as):
    now = datetime.now(UTC)
    db.add(ConnectorStatus(name="sentinelone", last_attempt=now, last_success=now, detail={}))
    db.add(Incident(title="SentinelOne: x.exe on WS-9", severity="critical", status="new", rule="s1", code="EP-05", subject="WS-9",
                    dedup_key="k1", first_seen=now, last_seen=now, alert_count=1))
    db.commit()
    login_as(["soc_analyst"])
    r = client.get("/api/v1/reports/posture")
    assert r.status_code == 200, r.text
    d = r.json()
    ep = next(a for a in d["areas"] if a["key"] == "endpoints")
    assert ep["monitored"] and ep["score"] == 67 and ep["items"][0]["code"] == "EP-05" and "endpoint" in ep["items"][0]["impact"].lower()
    ident = next(a for a in d["areas"] if a["key"] == "identity")
    assert ident["monitored"] is False and ident["score"] is None
    assert d["priorities"][0]["code"] == "EP-05" and d["open_incidents"] == 1 and d["totals"]["critical"] == 1
    # five areas unknown (50) and endpoints 67, weighted: (67*20 + 50*80) / 100 = 53.4
    assert d["overall"] == {"score": 53, "grade": "D", "label": "Weak"}
    assert d["monitoring"]["areas_monitored"] == 1 and len(d["soc"]) >= 3
    assert db.query(AuditLog).filter(AuditLog.action == "report.posture").count() == 1
