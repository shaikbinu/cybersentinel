# ruff: noqa: E501  (finding text)
"""Cloud security: Microsoft Azure and Oracle Cloud (OCI). Read-only. Runs in the cs-intel worker; each cloud is
added on the Integrations page and its internet destinations are approved there like every other host.

Each check reads, with a read-only identity in the customer's cloud: the security score, open security
recommendations, which protection is switched on, active security alerts, this month's and last month's cost by
service, and the provider's own saving recommendations. Nothing is created, changed or deleted in the cloud account.

The two collectors (cloud_azure, cloud_oci) return the same shape, so one page and one set of findings serve both:

    accounts          [{id, name, state}]                         subscriptions, or the tenancy
    score             {percent, label, current, max} or None
    controls          [{name, current, max, unhealthy}]           score by control (Azure)
    recommendations   [{name, severity, resources, accounts}]     open, worst first
    plans             [{account, name, on, tier}]                 protection switched on or off
    alerts            [{id, title, severity, status, time, resource, account, url, description}]
    cost              {currency, month_to_date, last_month, by_service: [{name, amount}], daily: [{d, amount}]}
    savings           [{title, impact, resource, detail, saving, currency, period}]
    missing           ["part (account): why"]                     parts that could not be read this time

A part is None when it could not be read for any account; the last good value is then kept and named in `stale`.
The snapshot is kept in core.connector_status under the integration's name (detail.snapshot), replaced on every
check, with one score per day in detail.history.
"""

from datetime import UTC, datetime

from sqlalchemy.orm import Session

from . import providers
from .feeds import _status, clean
from .models import ConnectorStatus, FeedStatus

PARTS = ("score", "controls", "recommendations", "plans", "alerts", "cost", "savings")
HISTORY_DAYS = 90
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}

PROVIDERS: dict[str, dict] = {
    "azure": {
        "label": "Microsoft Azure", "code": "AZ", "link": "/cloud/azure",
        "alert_steps": "Open the alert in Defender for Cloud (Security alerts), check the affected resource and follow the alert's own response steps. Then set its status there.",
        "rec_steps": "Open the Microsoft Azure page: fix the recommendations that affect the most resources first. Each one links to its fix in Defender for Cloud.",
        "plan_severity": "low",
        "plan_title": "Defender for Cloud protection is off for: {names}",
        "plan_steps": "Defender for Cloud, Environment settings, the subscription: turn on the plans for the resource types you run. Plans are paid per resource; the free tier gives recommendations only, no threat detection.",
    },
    "oci": {
        "label": "Oracle Cloud", "code": "OC", "link": "/cloud/oracle",
        "alert_steps": "Open the problem in Cloud Guard (Problems), check the affected resource and who changed it, then remediate or resolve it there.",
        "rec_steps": "Open the Oracle Cloud page: fix the problems that affect the most resources first.",
        "plan_severity": "medium",
        "plan_title": "Cloud Guard is not enabled in the tenancy",
        "plan_steps": "Oracle Cloud console, Identity & Security, Cloud Guard: enable it, choose a reporting region and add the root compartment as a target. Cloud Guard is free.",
    },
}


class Skip(providers.ServiceError):
    """One part could not be read (role missing, service off, rate limit). The other parts still run."""


def collector(template: str):
    from . import cloud_azure, cloud_oci
    return {"azure": cloud_azure, "oci": cloud_oci}[template]


def run(db: Session, name: str, template: str, creds: dict, settings: dict, http=None,
        now: datetime | None = None) -> str:
    """One check of a cloud account. Raises ServiceError when nothing could be read (the last snapshot is kept)."""
    now = now or datetime.now(UTC)
    row = db.get(ConnectorStatus, name) or ConnectorStatus(name=name)
    old = dict(row.detail or {})
    row.last_attempt = now
    try:
        snap = collector(template).collect(creds, settings, http, now)
    except providers.ServiceError as e:
        row.last_error = clean(str(e), 500)
        db.add(row)
        db.commit()
        raise
    prev = old.get("snapshot") or {}
    stale = [p for p in PARTS if snap.get(p) is None and prev.get(p) is not None]
    for p in stale:
        snap[p] = prev[p]
    snap.update(stale=stale, checked_at=now.isoformat(), provider=template)
    today = now.date().isoformat()
    history = [h for h in old.get("history") or [] if isinstance(h, dict) and h.get("d") != today]
    pct = (snap.get("score") or {}).get("percent")
    if isinstance(pct, int | float) and "score" not in stale:
        history.append({"d": today, "p": round(float(pct), 1)})
    row.detail = {"snapshot": snap, "history": history[-HISTORY_DAYS:]}
    row.last_success, row.last_error = now, None
    db.add(row)
    alerts, recs = snap.get("alerts") or [], snap.get("recommendations") or []
    _status(db, name, success=True, count=len(alerts) + len(recs))
    db.commit()
    score = f"score {pct:g}%" if isinstance(pct, int | float) else "no score yet"
    gaps = f", {len(snap.get('missing') or [])} part(s) not readable" if snap.get("missing") else ""
    return (f"{len(snap.get('accounts') or [])} account(s), {score}, {len(alerts)} active alert(s), "
            f"{len(recs)} open recommendation(s){gaps}")


def test(template: str):
    def _test(creds: dict, settings: dict) -> str:
        return collector(template).test(creds, settings)
    return _test


def summary(db: Session, template: str) -> dict:
    from . import integrations as ig
    info = PROVIDERS[template]
    out = {"provider": template, "label": info["label"]}
    r = next(iter(ig.added(db, template)), None)
    if r is None:
        return {**out, "configured": False}
    st = db.get(ConnectorStatus, r.name)
    detail = (st.detail or {}) if st else {}
    f = db.get(FeedStatus, r.name)
    return {**out, "configured": True, "enabled": r.enabled, "last_success": f.last_success if f else None,
            "last_attempt": f.last_attempt if f else None, "last_error": f.last_error if f else None,
            "snapshot": detail.get("snapshot"), "history": detail.get("history") or []}


def findings(db: Session) -> list[dict]:
    """AZ- and OC- findings for the Alerts page: active cloud security alerts (one each), high-severity
    recommendations (grouped) and protection that is switched off (grouped)."""
    out = []
    for template, info in PROVIDERS.items():
        s = summary(db, template)
        snap = s.get("snapshot")
        if not s.get("configured") or not s.get("enabled") or not snap:
            continue
        base = {"category": "Cloud", "source": info["label"], "seen": snap.get("checked_at"), "link": info["link"]}
        code = info["code"]
        shown = [a for a in snap.get("alerts") or [] if a.get("severity") in ("critical", "high", "medium")]
        for a in shown[:20]:
            out.append({**base, "code": f"{code}-01", "severity": a["severity"],
                        "subject": clean(a.get("resource") or a.get("account") or info["label"], 120),
                        "title": clean(f"{info['label']} security alert: {a.get('title')}", 300),
                        "steps": info["alert_steps"]})
        high = [r for r in snap.get("recommendations") or [] if r.get("severity") in ("critical", "high")]
        if high:
            n = sum(int(r.get("resources") or 0) for r in high)
            out.append({**base, "code": f"{code}-02", "severity": "medium", "subject": f"{len(high)} recommendation(s)",
                        "title": f"{len(high)} high-severity security recommendation(s) open in {info['label']}, on {n} resource(s)",
                        "steps": info["rec_steps"]})
        off = [p for p in snap.get("plans") or [] if p.get("on") is False]
        if off:
            names = sorted({clean(p.get("name"), 40) for p in off})
            accounts = sorted({clean(p.get("account"), 60) for p in off if p.get("account")})
            out.append({**base, "code": f"{code}-03", "severity": info["plan_severity"],
                        "subject": clean(", ".join(accounts) or info["label"], 120),
                        "title": clean(info["plan_title"].format(names=", ".join(names[:12])), 300),
                        "steps": info["plan_steps"]})
    return out
