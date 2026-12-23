"""M365 Security page: Microsoft 365 / Entra ID posture and sign-in activity from the m365 connector (module 8)."""

import csv
import io
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit, noise
from ..connectors import m365
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..models import Alert, ConnectorStatus, Integration, M365SigninSeen

router = APIRouter(prefix="/identity", tags=["identity"])


STEPS = {
    "mfa_policy": "Entra admin center > Protection > Conditional Access > Create new policy from templates > "
                  "\"Require multifactor authentication for all users\". Exclude two emergency (break-glass) accounts "
                  "and the directory synchronization accounts, run it in Report-only for a few days, then turn it On.",
    "defaults": "Without Conditional Access licences: Entra admin center > Identity > Overview > Properties > Manage "
                "security defaults > Enabled. With Entra ID P1, use the Conditional Access policies instead (the two "
                "cannot be on together).",
    "legacy_auth": "Conditional Access > Create new policy from templates > \"Block legacy authentication\" (all "
                   "users, client apps Exchange ActiveSync and Other clients, grant Block). First filter the sign-in "
                   "logs by Client app (legacy) to find devices that still use it, such as scanners sending mail "
                   "with SMTP AUTH.",
    "user_mfa": "Entra admin center > Protection > Authentication methods > Registration campaign: enable it for "
                "Microsoft Authenticator. The MFA policy above also asks unregistered users to register at their next "
                "sign-in. The full list is under Authentication methods > User registration details.",
    "admin_mfa": "Register MFA for these administrators now, then Conditional Access > template \"Require "
                 "phishing-resistant multifactor authentication for administrators\".",
    "sync_accounts": "Directory sync accounts (Entra Connect) cannot use MFA by design. Exclude the Directory "
                     "Synchronization Accounts role from MFA policies and restrict it instead: a Conditional Access "
                     "policy for that role, all locations except a named location holding the Entra Connect "
                     "server's public address, grant Block.",
    "global_admins": "Entra admin center > Roles & admins > Global Administrator: keep 2 to 4 (two of them "
                     "emergency accounts); give the others a narrower role (for example User or Exchange "
                     "Administrator), ideally through Privileged Identity Management.",
}
ORDER = {"fail": 0, "warn": 1, "pass": 2}


def _check(key: str, status: str, text: str) -> dict:
    return {"key": key, "status": status, "text": text, "steps": STEPS.get(key) if status != "pass" else None}


def checks(p: dict) -> list[dict]:
    """Pass / warn / fail lines from a posture snapshot (only for the parts that could be read), the ones to fix
    first, each with concrete Entra steps."""
    out = []
    ca = p.get("conditional_access")
    if ca is not None:
        out.append(_check("mfa_policy", "pass" if ca["mfa_all_users"] else "fail",
                          "A Conditional Access policy requires MFA for all users" if ca["mfa_all_users"]
                          else "No enabled Conditional Access policy requires MFA for all users"))
        out.append(_check("legacy_auth", "pass" if ca["blocks_legacy_auth"] else "fail",
                          "Legacy authentication is blocked" if ca["blocks_legacy_auth"]
                          else "Legacy authentication is not blocked (Exchange ActiveSync, other clients): it skips "
                               "MFA and is the usual target of password spraying"))
    sd = p.get("security_defaults")
    if sd is not None and ca is not None and not ca["enabled"]:
        out.append(_check("defaults", "pass" if sd else "fail", "Security defaults are on" if sd else
                          "Security defaults are off and no Conditional Access policy is enabled: nothing enforces "
                          "MFA"))
    mfa = p.get("mfa")
    if mfa is not None:
        admins = [u for u in mfa["admins_without_mfa"] if not m365.is_sync_account(u)]
        sync = [u for u in mfa["admins_without_mfa"] if m365.is_sync_account(u)]
        out.append(_check("admin_mfa", "pass" if not admins else "fail",
                          "Every administrator is registered for MFA" + (" (directory sync accounts aside)"
                                                                          if sync else "") if not admins
                          else f"{len(admins)} administrator(s) not registered for MFA"))
        if sync:
            ok = (ca or {}).get("sync_restricted")
            out.append(_check("sync_accounts", "pass" if ok else "warn",
                              f"{len(sync)} directory sync account(s) (Entra Connect) without MFA, which is by design"
                              + (": restricted to the sync server's address by Conditional Access" if ok else
                                 ": not restricted to the sync server's address" if ok is False else
                                 ": check that they are restricted to the sync server's address")))
        share = mfa["without_mfa"] / mfa["users"] if mfa["users"] else 0
        out.append(_check("user_mfa", "pass" if share == 0 else "warn" if share < 0.1 else "fail",
                          f"{mfa['without_mfa']} of {mfa['users']} users not registered for MFA"
                          + (f" ({share:.0%})" if share else "")))
    roles = p.get("roles")
    if roles is not None:
        ga = roles["global_admins"]
        out.append(_check("global_admins", "pass" if 2 <= ga <= 4 else "warn",
                          f"{ga} Global Administrator(s) (Microsoft recommends 2 to 4, and fewer than 5)"))
    return sorted(out, key=lambda c: ORDER[c["status"]])


def _failed_rows(db: Session, since: datetime, limit: int) -> list[dict]:
    """Failed sign-ins, newest first, with whether a successful sign-in of the same account followed (from any
    address, and from the same address), from the per-account baseline."""
    rows = db.execute(select(Alert).where(Alert.source == m365.NAME, Alert.ts >= since,
                                          Alert.rule_groups.any("authentication_failed"))
                      .order_by(Alert.ts.desc()).limit(limit)).scalars().all()
    accts = sorted({str((a.raw or {}).get("user") or "").lower() for a in rows} - {""})
    last_any: dict[str, datetime] = {}
    last_at: dict[tuple, datetime] = {}
    for i in range(0, len(accts), 500):
        for r in db.execute(select(M365SigninSeen).where(M365SigninSeen.account.in_(accts[i:i + 500]))).scalars():
            last_at[(r.account, r.ip)] = r.last_seen
            last_any[r.account] = max(last_any.get(r.account, r.last_seen), r.last_seen)
    org = m365.org_addresses(db)
    out = []
    for a in rows:
        raw = a.raw or {}
        acct = str(raw.get("user") or "").lower()
        code = raw.get("errorCode")
        out.append({"id": a.id, "ts": a.ts, "account": raw.get("user"), "src_ip": a.src_ip,
                    "country": raw.get("country"), "city": raw.get("city"),
                    "reason": raw.get("reason") or m365.REASONS.get(code) or raw.get("failureReason"),
                    "error_code": code, "client": raw.get("client"), "app": raw.get("app"),
                    "mfa": raw.get("mfa") or (m365.mfa_result(code, {}) if isinstance(code, int) else None),
                    "success_after": bool(acct in last_any and last_any[acct] > a.ts),
                    "success_after_same_address": bool(last_at.get((acct, a.src_ip or "")) and
                                                       last_at[(acct, a.src_ip or "")] > a.ts),
                    "organisation_address": org.why(a.src_ip)})
    return out


def _cell(v) -> str:
    v = "" if v is None else v.isoformat() if isinstance(v, datetime) else "yes" if v is True else "no" \
        if v is False else str(v)
    return "'" + v if v[:1] in ("=", "+", "-", "@", "\t", "\r") else v     # no formulas in a spreadsheet


@router.get("/failed-signins")
def failed_signins(request: Request, days: int = Query(7, ge=1, le=30), fmt: str = Query("json", alias="format",
                                                                                          pattern="^(json|csv)$"),
                   p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    """Every failed Microsoft 365 sign-in in the window (at most 5000): which account, from which address. CSV export
    is audited (it holds account names)."""
    rows = _failed_rows(db, datetime.now(UTC) - timedelta(days=days), 5000)
    if fmt == "json":
        return {"days": days, "rows": rows}
    cols = [("ts", "Time (UTC)"), ("account", "Account"), ("src_ip", "Source address"), ("country", "Country"),
            ("city", "City"), ("reason", "Error reason"), ("error_code", "Error code"), ("client", "Client app"),
            ("app", "Application"), ("mfa", "MFA result"), ("success_after", "Success for the account afterwards"),
            ("success_after_same_address", "Success from the same address afterwards"),
            ("organisation_address", "Organisation address")]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([c[1] for c in cols])
    for r in rows:
        w.writerow([_cell(r[k]) for k, _ in cols])
    audit.record(db, "identity.export", actor_id=p.user.id, actor=p.user.username, object_type="m365",
                 object_id="failed-signins", ip=client_ip(request), details={"days": days, "rows": len(rows)})
    db.commit()
    name = f"failed-signins-{datetime.now(UTC):%Y%m%d-%H%M}.csv"
    return Response(buf.getvalue(), media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{name}"'})


def _infostealer(db: Session) -> list[dict]:
    """Accounts whose address was found on a computer infected by password-stealing malware (Dark Web Monitoring)."""
    from .. import darkweb
    rows = darkweb.infections(db)
    per: dict[str, dict] = {}
    for r in rows:
        a = per.setdefault(r["account"], {"account": r["account"], "severity": r["severity"], "infections": 0,
                                          "latest": r["infected_at"], "machines": [], "m365_active": r["m365_active"],
                                          "failed_signins_30d": r["failed_signins_30d"]})
        a["infections"] += 1
        if r["machine"] and r["machine"] not in a["machines"]:
            a["machines"].append(r["machine"])
    rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    return sorted(per.values(), key=lambda a: (-rank.get(a["severity"], 0), a["account"]))[:500]


@router.get("/summary")
def summary(days: int = Query(7, ge=1, le=30), p: Principal = Depends(require("assessments.read")),
            db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(days=days)
    row = Integration.find(db, m365.NAME)
    st = ConnectorStatus.find(db, m365.NAME)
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
        "checks": checks(posture), "posture": {k: _lean(posture.get(k)) for k in ("mfa", "roles", "conditional_access",
                                                                                  "security_defaults")},
        "days": days, "rules": rules, "organisation_addresses": _org_list(db),
        "analytics": _analytics(db, since, list(fails)),
        "dashboard": _dashboard(db, since, days, list(fails), posture),
        "activity": {k: v for k, v in (d.get("activity") or {}).items() if k != "domains"},
        "mail_share": _mail_share(db, base),
        "infostealer": _infostealer(db),
        "failed_signins": {"total": len(fails), "addresses": len({a.src_ip for a in fails if a.src_ip}),
                           "accounts": len({str((a.raw or {}).get("user")).lower() for a in fails}),
                           "top_countries": [{"value": c, "count": n} for c, n in countries.most_common(8)],
                           "top_accounts": m365.top_users(list(fails))},
        "recent": [{"id": a.id, "ts": a.ts, "severity": a.severity, "level": a.level, "rule": a.rule_description,
                    "user": (a.raw or {}).get("user") or ", ".join((a.raw or {}).get("users") or []) or None,
                    "src_ip": a.src_ip, "country": (a.raw or {}).get("country"), "device": a.agent_name,
                    "url": (a.raw or {}).get("url")} for a in recent],
    }


def _mail_share(db: Session, base: tuple) -> list[dict]:
    """Mailbox and SharePoint / OneDrive alerts (phase 2), worst first."""
    rows = db.execute(select(Alert).where(*base, Alert.rule_groups.overlap(["mailbox", "sharepoint"]))
                      .order_by(Alert.level.desc(), Alert.ts.desc()).limit(100)).scalars()
    return [{"id": a.id, "ts": a.ts, "severity": a.severity, "rule_id": a.rule_id, "rule": a.rule_description,
             "user": (a.raw or {}).get("user"), "src_ip": a.src_ip,
             "kind": "Mailbox" if "mailbox" in (a.rule_groups or []) else "SharePoint / OneDrive"} for a in rows]


def _dashboard(db: Session, since: datetime, days: int, fails: list, posture: dict) -> dict:
    """Top of the M365 Security page: KPI tiles, a daily sign-in trend and posture gaps by severity."""
    from collections import Counter

    from .. import incidents
    from ..models import Incident
    now = datetime.now(UTC)
    base = (Alert.source == m365.NAME, Alert.ts >= since, noise.visible())
    per_account = Counter(str((a.raw or {}).get("user") or "").lower() for a in fails)
    open_attacked = db.execute(select(func.count()).select_from(Incident).where(
        Incident.rule == "m365_account", Incident.status.in_(incidents.OPEN))).scalar_one()
    flagged = db.execute(select(func.count()).select_from(Alert).where(
        *base, Alert.rule_groups.any("authentication_success"), Alert.level >= 7)).scalar_one()
    risk = db.execute(select(func.count()).select_from(Alert).where(
        *base, Alert.rule_groups.any("identity_risk"))).scalar_one()
    admin = db.execute(select(func.count()).select_from(Alert).where(
        *base, Alert.rule_groups.any("directory_audit"), Alert.level >= 7)).scalar_one()
    mfa = posture.get("mfa") or {}
    users, without = mfa.get("users"), mfa.get("without_mfa")
    coverage = round(100 * (users - without) / users) if isinstance(users, int) and users and \
        isinstance(without, int) else None
    ok_accounts = db.execute(select(func.count(func.distinct(M365SigninSeen.account))).where(
        M365SigninSeen.last_seen >= since)).scalar_one()
    day = func.date_trunc("day", Alert.ts)
    by_day = {r[0].date().isoformat(): r[1] for r in db.execute(
        select(day, func.count()).where(*base, Alert.rule_groups.any("authentication_failed")).group_by(day)).all()}
    flagged_day = {r[0].date().isoformat(): r[1] for r in db.execute(
        select(day, func.count()).where(*base, Alert.rule_groups.any("authentication_success"), Alert.level >= 7)
        .group_by(day)).all()}
    trend = []
    for i in range(days - 1, -1, -1):
        d = (now - timedelta(days=i)).date().isoformat()
        trend.append({"day": d, "failed": by_day.get(d, 0), "flagged": flagged_day.get(d, 0)})
    rank = {"fail": 0, "warn": 1}
    gaps = sorted(({"key": c["key"], "status": c["status"], "severity": "high" if c["status"] == "fail" else "medium",
                    "text": c["text"], "steps": c.get("steps")} for c in checks(posture) if c["status"] != "pass"),
                  key=lambda c: rank[c["status"]])
    return {
        "tiles": {"attacked_accounts": open_attacked, "accounts_5_failures": sum(1 for u, n in per_account.items()
                                                                                if u and n >= 5),
                  "mfa_coverage": coverage, "users": users, "without_mfa": without, "risky_signins": flagged + risk,
                  "risk_detections": risk, "flagged_successes": flagged, "failed": len(fails),
                  "accounts_signed_in": ok_accounts, "admin_changes": admin},
        "trend": trend, "gaps": gaps,
    }


@router.get("/exposure")
def exposure_summary(p: Principal = Depends(require("assessments.read")), db: Session = Depends(get_db)):
    """Dark Web Monitoring page: own accounts found in public breach data."""
    return _exposure(db)


def _exposure(db: Session) -> dict:
    """Dark web and exposure monitoring: own accounts found in public breach data (XposedOrNot, HIBP)."""
    from .. import exposure
    from .. import integrations as ig
    sources = [r.label or ig.BY_NAME[r.template].label for r in ig.added(db)
               if r.template in exposure.KINDS and r.enabled]
    return {**exposure.summary(db), "sources": sources, "accounts": exposure.accounts(db)[:500],
            "coverage": exposure.coverage(db), "checked_accounts": exposure.checked_accounts(db)}


def _lean(part):
    """Posture part without the long per-account lists kept for alert titles."""
    if isinstance(part, dict):
        return {k: v for k, v in part.items() if k not in ("users_without_mfa", "global_admin_upns")}
    return part


def _org_list(db: Session) -> list[dict]:
    org = m365.org_addresses(db)
    learned = [{"address": ip, "accounts": n, "source": "learned"}
               for ip, n in sorted(org.learned.items(), key=lambda x: -x[1])[:20]]
    return learned + [{"address": str(n), "accounts": None, "source": "allow-list"} for n in org.nets]


LEGACY_CLIENTS = ("exchange activesync", "imap", "pop", "smtp", "other clients", "autodiscover", "mapi",
                  "exchange web services", "offline address book", "outlook anywhere", "powershell")


def _analytics(db: Session, since: datetime, fails: list) -> dict:
    """Sign-in tiles and the Top addresses / Top users tables: failures from the alerts, successes from the
    per-account baseline (accounts and addresses that signed in successfully within the window)."""
    from collections import defaultdict
    org = m365.org_addresses(db)
    ok_rows = db.execute(select(M365SigninSeen).where(M365SigninSeen.last_seen >= since)).scalars().all()
    ips: dict = defaultdict(lambda: {"failed": 0, "accounts": set(), "ok_accounts": set(), "country": None})
    users: dict = defaultdict(lambda: {"failed": 0, "addresses": set(), "ok_addresses": set(), "last": None})
    legacy = 0
    for a in fails:
        raw = a.raw or {}
        u = str(raw.get("user") or "").lower()
        if any(x in str(raw.get("client") or "").lower() for x in LEGACY_CLIENTS):
            legacy += 1
        if a.src_ip:
            ips[a.src_ip]["failed"] += 1
            ips[a.src_ip]["accounts"].add(u)
            ips[a.src_ip]["country"] = ips[a.src_ip]["country"] or raw.get("country")
        if u:
            users[u]["failed"] += 1
            if a.src_ip:
                users[u]["addresses"].add(a.src_ip)
            users[u]["last"] = max(filter(None, [users[u]["last"], a.ts]))
    for r in ok_rows:
        ips[r.ip]["ok_accounts"].add(r.account)
        ips[r.ip]["country"] = ips[r.ip]["country"] or r.country
        users[r.account]["ok_addresses"].add(r.ip)
        users[r.account]["last"] = max(filter(None, [users[r.account]["last"], r.last_seen]))
    top_ips = sorted(ips.items(), key=lambda kv: (-kv[1]["failed"], -len(kv[1]["ok_accounts"])))[:15]
    top_users = sorted(users.items(), key=lambda kv: (-kv[1]["failed"], -len(kv[1]["addresses"])))[:15]
    return {
        "accounts_signed_in": len({r.account for r in ok_rows}), "addresses_signed_in": len({r.ip for r in ok_rows}),
        "failed": len(fails), "failed_accounts": len({str((a.raw or {}).get("user")).lower() for a in fails}),
        "legacy_failed": legacy,
        "top_ips": [{"ip": ip, "country": v["country"], "failed": v["failed"], "accounts_failed": len(v["accounts"]),
                     "accounts_signed_in": len(v["ok_accounts"]), "organisation": org.why(ip)} for ip, v in top_ips],
        "top_users": [{"account": u, "failed": v["failed"], "failed_from": len(v["addresses"]),
                       "signed_in_from": len(v["ok_addresses"]), "last": v["last"]} for u, v in top_users],
    }
