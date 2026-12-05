"""Identity Security page: Microsoft 365 / Entra ID posture and sign-in activity from the m365 connector (module 8)."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import noise
from ..connectors import m365
from ..db import get_db
from ..deps import Principal, require
from ..models import Alert, ConnectorStatus, Integration

router = APIRouter(prefix="/identity", tags=["identity"])


def checks(p: dict) -> list[dict]:
    """Pass / warn / fail lines from a posture snapshot (only for the parts that could be read)."""
    out = []
    ca = p.get("conditional_access")
    if ca is not None:
        out.append({"key": "mfa_policy", "status": "pass" if ca["mfa_all_users"] else "fail",
                    "text": "A Conditional Access policy requires MFA for all users" if ca["mfa_all_users"]
                    else "No enabled Conditional Access policy requires MFA for all users"})
        out.append({"key": "legacy_auth", "status": "pass" if ca["blocks_legacy_auth"] else "warn",
                    "text": "Legacy authentication is blocked" if ca["blocks_legacy_auth"]
                    else "No enabled policy blocks legacy authentication (Exchange ActiveSync, other clients), which "
                         "skips MFA"})
    sd = p.get("security_defaults")
    if sd is not None and ca is not None and not ca["enabled"]:
        out.append({"key": "defaults", "status": "pass" if sd else "fail",
                    "text": "Security defaults are on" if sd else
                    "Security defaults are off and no Conditional Access policy is enabled: nothing enforces MFA"})
    mfa = p.get("mfa")
    if mfa is not None:
        n = len(mfa["admins_without_mfa"])
        out.append({"key": "admin_mfa", "status": "pass" if not n else "fail",
                    "text": "Every administrator is registered for MFA" if not n
                    else f"{n} administrator(s) not registered for MFA"})
        share = mfa["without_mfa"] / mfa["users"] if mfa["users"] else 0
        out.append({"key": "user_mfa", "status": "pass" if share == 0 else "warn" if share < 0.1 else "fail",
                    "text": f"{mfa['without_mfa']} of {mfa['users']} users not registered for MFA"})
    roles = p.get("roles")
    if roles is not None:
        ga = roles["global_admins"]
        out.append({"key": "global_admins", "status": "pass" if 2 <= ga <= 4 else "warn",
                    "text": f"{ga} Global Administrator(s) (Microsoft recommends 2 to 4, and fewer than 5)"})
    return out


@router.get("/summary")
def summary(days: int = Query(7, ge=1, le=30), p: Principal = Depends(require("assessments.read")),
            db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(days=days)
    row = db.get(Integration, m365.NAME)
    st = db.get(ConnectorStatus, m365.NAME)
    d = (st.detail or {}) if st else {}
    posture = d.get("posture") or {}
    base = (Alert.source == m365.NAME, Alert.ts >= since, noise.visible())
    rules = [{"rule_id": r[0], "description": r[1], "level": r[2], "count": r[3], "addresses": r[4], "last": r[5]}
             for r in db.execute(select(Alert.rule_id, func.max(Alert.rule_description), func.max(Alert.level),
                                        func.count(), func.count(func.distinct(Alert.src_ip)), func.max(Alert.ts))
                                 .where(*base).group_by(Alert.rule_id).order_by(func.max(Alert.level).desc(),
                                                                                func.count().desc()).limit(20)).all()]
    fails = db.execute(select(Alert).where(*base, Alert.rule_groups.any("authentication_failed"))
                       .order_by(Alert.ts.desc()).limit(3000)).scalars().all()
    from collections import Counter
    countries = Counter(str((a.raw or {}).get("country")) for a in fails if (a.raw or {}).get("country"))
    recent = db.execute(select(Alert).where(*base, Alert.level >= 7).order_by(Alert.ts.desc()).limit(25)).scalars()
    return {
        "configured": bool(row and row.secret_fields), "enabled": bool(row and row.enabled),
        "last_success": st.last_success if st else None, "last_error": st.last_error if st else None,
        "skipped": d.get("skipped") or [], "posture_at": posture.get("at"), "missing": posture.get("missing") or [],
        "checks": checks(posture), "posture": {k: posture.get(k) for k in ("mfa", "roles", "conditional_access",
                                                                            "security_defaults")},
        "days": days, "rules": rules,
        "failed_signins": {"total": len(fails), "addresses": len({a.src_ip for a in fails if a.src_ip}),
                           "accounts": len({str((a.raw or {}).get("user")).lower() for a in fails}),
                           "top_countries": [{"value": c, "count": n} for c, n in countries.most_common(8)],
                           "top_accounts": m365.top_users(list(fails))},
        "recent": [{"id": a.id, "ts": a.ts, "severity": a.severity, "level": a.level, "rule": a.rule_description,
                    "user": (a.raw or {}).get("user") or ", ".join((a.raw or {}).get("users") or []) or None,
                    "src_ip": a.src_ip, "country": (a.raw or {}).get("country"), "device": a.agent_name,
                    "url": (a.raw or {}).get("url")} for a in recent],
    }
