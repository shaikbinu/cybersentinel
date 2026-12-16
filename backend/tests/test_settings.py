"""Settings page: organisation settings (validated, audited), read-only platform settings, and the out-of-hours hunt."""

from datetime import UTC, datetime, timedelta

from cybersentinel import hunting, orgsettings
from cybersentinel.models import Alert, AuditLog

H = {"X-CS-Request": "1"}
BODY = {"name": "Example Co", "work_start": 8, "work_end": 18, "work_days": [1, 2, 3, 4, 5]}


def _last(weekday: int, hour: int) -> datetime:
    """The most recent past datetime (UTC) on this ISO weekday at this hour."""
    now = datetime.now(UTC)
    d = now.replace(hour=hour, minute=0, second=0, microsecond=0)
    while d.isoweekday() != weekday or d >= now:
        d -= timedelta(days=1)
    return d


def test_settings_page_and_save(db, client, login_as):
    login_as(["platform_admin"])
    r = client.get("/api/v1/settings")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["organisation"]["work_days"] == [1, 2, 3, 4, 5] and body["organisation"]["name"] == ""
    assert any(x["env"] == "CS_DISPLAY_TIMEZONE" for x in body["platform"])
    r = client.put("/api/v1/settings/organisation", headers=H, json={**BODY, "work_days": [7, 1, 2, 3, 4, 4]})
    assert r.status_code == 200, r.text
    assert r.json()["organisation"]["work_days"] == [1, 2, 3, 4, 7]
    assert orgsettings.get(db)["name"] == "Example Co"
    a = db.query(AuditLog).filter(AuditLog.action == "settings.organisation").one()
    assert a.details["to"]["name"] == "Example Co" and a.details["from"]["name"] == ""
    assert client.put("/api/v1/settings/organisation", headers=H, json={**BODY, "work_end": 8}).status_code == 422
    assert client.put("/api/v1/settings/organisation", headers=H, json={**BODY, "work_days": [0]}).status_code == 422
    assert client.put("/api/v1/settings/organisation", headers=H, json={**BODY, "work_days": []}).status_code == 422


def test_settings_needs_permission(client, login_as):
    login_as(["soc_analyst"])
    assert client.get("/api/v1/settings").status_code == 403
    assert client.put("/api/v1/settings/organisation", headers=H, json=BODY).status_code == 403


def test_out_of_hours_hunt_uses_working_hours(db):
    for n, ts in enumerate((_last(6, 12), _last(3, 12), _last(3, 22))):      # Saturday noon, Wednesday noon and 10 pm
        db.add(Alert(source="wazuh", external_id=f"oh{n}", ts=ts, severity="high", level=8, rule_id=f"60{n}",
                     rule_description="User added to Domain Admins", rule_groups=[], mitre_ids=["T1098"],
                     mitre_tactics=[], agent_name="DC-01", raw={}))
    db.commit()
    start = hunting.since(14)
    assert {r["rule_id"] for r in hunting.off_hours_admin(db, start)} == {"600", "602"}
    orgsettings.save(db, {**BODY, "work_start": 0, "work_end": 24, "work_days": [1, 2, 3, 4, 5, 6, 7]}, None)
    db.commit()
    assert hunting.off_hours_admin(db, start) == []
