"""Organisation settings (Settings page): the organisation's name and working hours, kept in core.settings.

Working hours are read in the console's time zone (CS_DISPLAY_TIMEZONE). The "Admin activity out of hours" hunt uses
them. Changing them needs settings.manage and is audited with the old and new values.
"""

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from .models import Setting

KEY = "organisation"
DAYS = (1, 2, 3, 4, 5, 6, 7)                 # ISO weekdays: 1 Monday ... 7 Sunday
DEFAULT = {"name": "", "work_start": 8, "work_end": 18, "work_days": [1, 2, 3, 4, 5]}


def get(db: Session) -> dict:
    row = db.get(Setting, KEY)
    v = row.value if row is not None and isinstance(row.value, dict) else {}
    out = dict(DEFAULT)
    if isinstance(v.get("name"), str):
        out["name"] = v["name"][:100]
    for k in ("work_start", "work_end"):
        if isinstance(v.get(k), int) and 0 <= v[k] <= 24:
            out[k] = v[k]
    days = v.get("work_days")
    if isinstance(days, list) and all(isinstance(d, int) and d in DAYS for d in days):
        out["work_days"] = sorted(set(days))
    out["updated_at"] = row.updated_at if row is not None else None
    return out


def save(db: Session, value: dict, user_id) -> tuple[dict, dict]:
    """Store new settings; returns (old, new) without the timestamp. The caller audits and commits."""
    old = {k: v for k, v in get(db).items() if k != "updated_at"}
    new = {"name": value["name"].strip()[:100], "work_start": int(value["work_start"]),
           "work_end": int(value["work_end"]), "work_days": sorted(set(value["work_days"]))}
    row = db.get(Setting, KEY)
    if row is None:
        db.add(Setting(key=KEY, value=new, updated_by=user_id, updated_at=datetime.now(UTC)))
    else:
        row.value, row.updated_by, row.updated_at = new, user_id, datetime.now(UTC)
    return old, new


def platform() -> list[dict]:
    """Settings that come from /etc/cybersentinel/site.env on the server: shown read-only on the Settings page."""
    from .config import get_settings
    s = get_settings()
    yn = {True: "On", False: "Off"}
    return [
        {"group": "Display", "label": "Time zone", "value": s.display_timezone, "env": "CS_DISPLAY_TIMEZONE"},
        {"group": "Display", "label": "Site name on the map", "value": s.site_label or "From the time zone",
         "env": "CS_SITE_LABEL"},
        {"group": "Incidents", "label": "Alert level that opens an incident on its own",
         "value": str(s.incident_min_level), "env": "CS_INCIDENT_MIN_LEVEL"},
        {"group": "Incidents", "label": "Alerts kept for", "value": f"{s.alert_retention_days} days", "env": ""},
        {"group": "Local AI", "label": "Local AI", "value": yn[s.ai_enabled], "env": "CS_AI_ENABLED"},
        {"group": "Local AI", "label": "AI request time limit", "value": f"{s.ai_timeout_seconds} seconds",
         "env": "CS_AI_TIMEOUT_SECONDS"},
        {"group": "Privacy", "label": "Internal domains never looked up outside",
         "value": s.internal_domains or "None", "env": "CS_INTERNAL_DOMAINS"},
        {"group": "Sign-in", "label": "Longest session", "value": f"{s.session_absolute_hours} hours", "env": ""},
        {"group": "Sign-in", "label": "Signed out when idle for", "value": f"{s.session_idle_minutes} minutes",
         "env": ""},
        {"group": "Sign-in", "label": "Account locked after",
         "value": f"{s.login_max_failures} failed sign-ins, for {s.login_lockout_minutes} minutes", "env": ""},
        {"group": "Sign-in", "label": "Second factor", "value": "Required for every account (authenticator app)",
         "env": ""},
    ]
