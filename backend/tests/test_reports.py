# ruff: noqa: E501
"""Reports page: catalogue by permission, last generated, SOC activity report, incidents CSV."""

import csv
import io
from datetime import UTC, datetime, timedelta

from cybersentinel import activity
from cybersentinel.models import AuditLog, Incident


def inc(db, title, severity="high", status="new", created=None, closed=None, **kw):
    now = datetime.now(UTC)
    created = created or now
    i = Incident(title=title, severity=severity, status=status, rule=kw.pop("rule", "r1"), dedup_key=title,
                 first_seen=created, last_seen=created, alert_count=kw.pop("alert_count", 1),
                 created_at=created, updated_at=closed or created, closed_at=closed, **kw)
    db.add(i)
    db.commit()
    return i


def test_catalogue_follows_permissions_and_readiness(client, login_as):
    login_as(["customer_viewer"])
    r = client.get("/api/v1/reports")
    assert r.status_code == 200, r.text
    d = r.json()
    by = {e["key"]: e for e in d["reports"]}
    assert {"posture", "activity", "incidents_csv", "vulnerabilities_csv", "darkweb"} <= by.keys()
    assert by["posture"]["available"] and by["posture"]["ready"] and by["posture"]["last"] is None
    assert by["vulnerabilities_csv"]["ready"] is False and "scan" in by["vulnerabilities_csv"]["note"]
    assert by["activity"]["options"]["days"] == [7, 30, 90]
    assert "audit" not in by["posture"] and d["scope"] == "all"   # customer_viewer holds audit.read


def test_catalogue_needs_reports_read(client, login_as):
    login_as(["platform_admin"])
    assert client.get("/api/v1/reports").status_code == 403


def test_last_generated_and_recent_scope(client, login_as, db):
    login_as(["soc_analyst"], username="ana")
    assert client.get("/api/v1/reports/posture").status_code == 200
    d = client.get("/api/v1/reports").json()
    by = {e["key"]: e for e in d["reports"]}
    assert by["posture"]["last"]["by"] == "ana" and by["activity"]["last"] is None
    assert d["scope"] == "own" and [x["action"] for x in d["recent"]] == ["report.posture"]
    # what provider staff generated across all customers is not a customer's to see
    client.post("/api/v1/auth/logout", headers={"X-CS-Request": "1"})
    login_as(["customer_analyst"], username="cust")
    d = client.get("/api/v1/reports").json()
    assert d["recent"] == [] and {e["key"]: e for e in d["reports"]}["posture"]["last"] is None
    assert client.get("/api/v1/reports/posture").status_code == 200
    # a colleague in the same organisation sees who generated it last, but not in their own history
    client.post("/api/v1/auth/logout", headers={"X-CS-Request": "1"})
    login_as(["customer_analyst"], username="cust2")
    d = client.get("/api/v1/reports").json()
    assert d["recent"] == [] and {e["key"]: e for e in d["reports"]}["posture"]["last"]["by"] == "cust"


def test_activity_report_counts_and_audit(client, login_as, db):
    now = datetime.now(UTC)
    inc(db, "a", "critical", code="ID-01", subject="alice@x.test", src_ip="203.0.113.9", mitre_ids=["T1110"], created=now - timedelta(days=2))
    inc(db, "b", "high", status="resolved", code="ID-01", subject="alice@x.test", created=now - timedelta(days=3), closed=now - timedelta(days=2))
    inc(db, "c", "medium", status="false_positive", code="NW-02", created=now - timedelta(days=5), closed=now - timedelta(days=4, hours=12))
    inc(db, "old", "low", created=now - timedelta(days=60))
    login_as(["soc_lead"])
    r = client.get("/api/v1/reports/activity?days=7")
    assert r.status_code == 200, r.text
    d = r.json()
    t = d["totals"]
    assert (t["opened"], t["closed"], t["false_positive"], t["opened_still_open"], t["open_now"]) == (3, 2, 1, 1, 2)
    assert t["mean_hours_to_close"] == 18.0 and t["median_hours_to_close"] == 18.0
    assert d["severity"] == {"critical": 1, "high": 1, "medium": 1, "low": 0}
    assert d["rules"][0] == {"code": "ID-01", "title": "a", "count": 2}
    assert d["assets"][0] == {"name": "alice@x.test", "count": 2} and d["addresses"][0]["name"] == "203.0.113.9"
    assert d["mitre"] == [{"name": "T1110", "count": 1}]
    assert len(d["daily"]) == 8 and sum(x["opened"] for x in d["daily"]) == 3
    assert d["incidents"][0]["severity"] == "critical" and d["more"] == 0
    row = db.query(AuditLog).filter(AuditLog.action == "report.activity").one()
    assert row.object_id == "activity-7d" and row.details["opened"] == 3
    assert client.get("/api/v1/reports/activity?days=91").status_code == 422


def test_activity_empty_period():
    assert activity._median([]) is None and activity._median([1, 3, 10]) == 3 and activity._median([1, 3]) == 2


def test_incidents_csv_filters_and_neutralises_formulas(client, login_as, db):
    now = datetime.now(UTC)
    inc(db, "=HYPERLINK(\"x\")", "high", subject="-bob", created=now - timedelta(days=1))
    inc(db, "closed one", "low", status="resolved", resolution="patched", created=now - timedelta(days=1), closed=now)
    inc(db, "too old", created=now - timedelta(days=40))
    login_as(["customer_analyst"])
    r = client.get("/api/v1/reports/incidents.csv?days=30&status=all")
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    rows = list(csv.reader(io.StringIO(r.text)))
    assert rows[0][0] == "ID" and len(rows) == 3
    titles = {x[2] for x in rows[1:]}
    assert "'=HYPERLINK(\"x\")" in titles and "too old" not in titles
    assert any(x[7] == "'-bob" for x in rows[1:])
    closed = list(csv.reader(io.StringIO(client.get("/api/v1/reports/incidents.csv?status=closed").text)))
    assert len(closed) == 2 and closed[1][17] == "patched" and closed[1][15]
    assert client.get("/api/v1/reports/incidents.csv?status=bogus").status_code == 422
    assert db.query(AuditLog).filter(AuditLog.action == "report.export", AuditLog.object_id == "incidents").count() == 2


def test_incidents_csv_needs_incident_access(client, login_as):
    login_as(["platform_admin"])
    assert client.get("/api/v1/reports/incidents.csv").status_code == 403
    assert client.get("/api/v1/reports/activity").status_code == 403
