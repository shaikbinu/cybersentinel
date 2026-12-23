"""Alert noise control: what is noisiest, what is suppressed, and the suppression list (audited)."""

from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy import and_, func, select
from sqlalchemy.orm import Session

from .. import ai_digest, audit, noise
from ..db import get_db
from ..deps import Principal, client_ip, require
from ..errors import Problem
from ..models import Alert, AlertSuppression, NoiseProposal
from ..schemas import SuppressionIn, SuppressionOut

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _matched(db: Session, s: AlertSuppression, since: datetime) -> int:
    cond = [Alert.source == s.source, Alert.ts >= since]
    if s.rule_id:
        cond.append(Alert.rule_id == s.rule_id)
    if s.agent_name:
        cond.append(Alert.agent_name == s.agent_name)
    if s.rule_group:
        cond.append(Alert.rule_groups.any(s.rule_group))
    return db.execute(select(func.count()).select_from(Alert).where(and_(*cond), ~noise.protected())).scalar_one()


def _out(db: Session, s: AlertSuppression, since: datetime) -> SuppressionOut:
    return SuppressionOut(id=s.id, source=s.source, rule_id=s.rule_id, agent_name=s.agent_name,
                          rule_group=s.rule_group, reason=s.reason, category=s.category, created_by=s.created_by,
                          created_at=s.created_at, matched_24h=_matched(db, s, since))


CATEGORY = {"ID": "Identity", "NET": "Network", "EP": "Endpoint"}
SOURCE = {"ID": "Microsoft 365", "NET-01": "FortiGate", "NET-02": "FortiGate", "NET-03": "FortiGate",
          "NET-04": "Clear NDR", "EP-05": "SentinelOne", "EP": "Wazuh"}
M365_CHECK_CODES = {"mfa_policy": "PS-01", "legacy_auth": "PS-02", "defaults": "PS-03", "user_mfa": "PS-04",
                    "admin_mfa": "PS-05", "sync_accounts": "PS-06", "global_admins": "PS-07"}
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def _findings(db: Session) -> list[dict]:
    """Posture gaps (not attacks): failed Microsoft 365 checks and the latest Active Directory assessment."""
    from ..connectors import m365
    from ..models import AdAssessment, AdFinding, ConnectorStatus
    from .identity import checks
    out = []
    st = ConnectorStatus.find(db, m365.NAME)
    posture = ((st.detail or {}) if st else {}).get("posture") or {}
    for c in checks(posture):
        if c["status"] == "pass":
            continue
        out.append({"code": M365_CHECK_CODES.get(c["key"], "PS-00"), "severity": "high" if c["status"] == "fail"
                    else "medium", "category": "Identity", "source": "Microsoft 365", "subject": "tenant",
                    "title": c["text"], "steps": c.get("steps"), "seen": posture.get("at"), "link": "/identity"})
    a = db.execute(select(AdAssessment).where(AdAssessment.status == "done").order_by(AdAssessment.id.desc())
                   .limit(1)).scalars().first()
    if a is not None:
        for f in db.execute(select(AdFinding).where(AdFinding.assessment_id == a.id,
                                                    AdFinding.severity.in_(("critical", "high", "medium")))
                            ).scalars():
            out.append({"code": f"AD-{f.check_id}"[:24], "severity": f.severity, "category": "Active Directory",
                        "source": "Active Directory", "subject": f"{f.count} object(s)" if f.count else a.domain,
                        "title": f.title, "steps": f.recommendation, "seen": a.finished_at, "link": "/ad"})
    out += _exposure_findings(db)
    out += _edr_findings(db)
    out += _vuln_findings(db)
    out += _darkweb_findings(db)
    from .. import ndr_findings
    out += ndr_findings.findings(db)
    from .. import attacksurface
    out += attacksurface.findings(db)
    from .. import cloud
    out += cloud.findings(db)
    from .. import backup
    out += backup.findings(db)
    return sorted(out, key=lambda x: -SEV_RANK.get(x["severity"], 0))


EXPOSURE_STEPS = ("Reset the password of this account now if it has not changed since the breach, and make sure the "
                  "account uses MFA. Ask the user whether they reused this password on other sites and change it "
                  "there too. Check its recent sign-ins on M365 Security for addresses or countries it does not "
                  "normally use.")


STEALER_STEPS = ("Reset the password now and revoke the account's sign-in sessions (Entra ID: the user, Revoke "
                 "sessions); remove MFA methods the user does not recognise. The computer that leaked it was infected "
                 "with password-stealing malware (often a personal or home device): have it cleaned or reinstalled "
                 "before it is used for work again, and change every password saved in its browser. Check sign-ins "
                 "since the infection date.")


def _darkweb_findings(db: Session) -> list[dict]:
    """DW-03 credentials stolen by infostealer malware (per account for Microsoft 365, own sites and remote access;
    other websites grouped), DW-04 access offered for sale, DW-06 employee computers infected (domain summary)."""

    from .. import darkweb
    from ..models import DarkwebRecord
    out = []
    other = []
    for a in darkweb.by_account(db):
        if not set(a["categories"]) & {"own", "m365", "remote"}:
            other.append(a)
            continue
        when = f", infected {a['latest']:%d %b %Y}" if a["latest"] else ""
        sites = ", ".join(a["sites"][:3]) + (" …" if len(a["sites"]) > 3 else "") if a["sites"] else \
            "computer " + (", ".join(a["machines"][:2]) or "not named")
        out.append({"code": "DW-03", "severity": a["severity"], "category": "Identity", "source": "Dark web monitoring",
                    "subject": a["subject"], "title": f"Password of {a['subject']} stolen by infostealer malware "
                    f"({sites}{when})", "steps": STEALER_STEPS, "seen": a["latest"], "link": "/darkweb"})
    if other:
        out.append({"code": "DW-03", "severity": "medium", "category": "Identity", "source": "Dark web monitoring",
                    "subject": f"{len(other)} account(s)", "title": f"{len(other)} account(s) with passwords for other "
                    "websites stolen by infostealer malware (reused passwords put work accounts at risk)",
                    "steps": STEALER_STEPS, "seen": max((a["latest"] for a in other if a["latest"]), default=None),
                    "link": "/darkweb"})
    for r in db.execute(select(DarkwebRecord).where(DarkwebRecord.kind == "for_sale")).scalars():
        subject = r.account or r.site_host
        out.append({"code": "DW-04", "severity": r.severity, "category": "Identity", "source": "Dark web monitoring",
                    "subject": subject, "title": f"Access to {subject} offered for sale"
                    + (f" on {r.venue}" if r.venue else ""),
                    "steps": "Treat the related accounts as compromised: reset passwords, revoke sessions, check the "
                             "infected computer and recent sign-ins.", "seen": r.infected_at or r.found_at,
                    "link": "/darkweb"})
    for e in darkweb.domain_events(db):
        if e["who"] != "employee" or e["likely_account"]:
            continue        # a named staff infection on the same day is already a DW-03 finding
        out.append({"code": "DW-06", "severity": e["severity"], "category": "Identity", "source": "Dark web monitoring",
                    "subject": e["domain"],
                    "title": f"Employee login of {e['domain']} captured by infostealer malware on "
                             f"{e['infected_at']:%d %b %Y} ({', '.join(e['urls'][:2]) or 'site not given'}); the free "
                             "service does not name the account",
                    "steps": "Get the account from a full infostealer report (import it on Dark Web Monitoring) or "
                             "the paid service; until then, check sign-ins to the listed site around that date.",
                    "seen": e["infected_at"], "link": "/darkweb"})
    return out


def _vuln_findings(db: Session) -> list[dict]:
    """VU-01: a CVE that attackers use (CISA KEV) on our hosts; VU-02: critical CVEs, grouped."""
    from .. import vulns
    out = []
    cves = vulns.by_cve(db)
    for c in cves:
        if not c["exploited"]:
            continue
        sev = "critical" if c["ransomware"] or c["severity"] == "critical" else "high"
        out.append({"code": "VU-01", "severity": sev, "category": "Vulnerability", "source": "Wazuh vulnerabilities",
                    "subject": c["cve"], "title": f"Actively exploited {c['cve']} on {c['hosts']} host(s)"
                    + (f" ({', '.join(c['packages'][:2])})" if c["packages"] else "")
                    + (", used by ransomware" if c["ransomware"] else ""),
                    "steps": "Patch or update the affected package on every listed host first; CISA requires a fix "
                             "by its due date for a reason. If a patch is not possible, isolate the service.",
                    "seen": None, "link": "/vulnerabilities"})
    crit = [c for c in cves if not c["exploited"] and c["severity"] == "critical"]
    if crit:
        out.append({"code": "VU-02", "severity": "high", "category": "Vulnerability", "source": "Wazuh vulnerabilities",
                    "subject": f"{len(crit)} CVE(s)",
                    "title": f"{len(crit)} critical vulnerabilities (not known to be exploited), "
                             f"{sum(c['hosts'] for c in crit)} host findings",
                    "steps": "Apply the latest updates on the affected hosts (Vulnerabilities page, by host).",
                    "seen": None, "link": "/vulnerabilities"})
    return out


def _edr_findings(db: Session) -> list[dict]:
    """EP-06: a computer in use (AD logon or Wazuh agent in the last 30 days) without SentinelOne (high, SB 6 Dec)."""
    from ..rulebook import THREATS
    from .endpoints import endpoint_findings, missing_edr
    steps = " ".join(THREATS["EP-06"][2])
    missing = [{"code": "EP-06", "severity": "high", "category": "Endpoint", "source": "SentinelOne coverage",
                "subject": m["name"], "title": f"No SentinelOne agent on {m['name']} (in use: {m['why']})",
                "steps": steps, "seen": m["seen"], "link": "/endpoints"} for m in missing_edr(db)]
    return missing + endpoint_findings(db)


def _exposure_findings(db: Session) -> list[dict]:
    """Own accounts found in public breach data with a password exposed (dark web and exposure monitoring)."""
    from .. import exposure
    out = []
    for a in exposure.accounts(db):
        if a["severity"] == "low":
            continue   # only an address, name or phone number leaked: shown on Dark Web Monitoring, not here
        names = [b["name"] for b in a["breaches"]]
        how = "exposed in clear or easy to crack" if a["severity"] == "high" else "exposed (hashed)"
        title = (f"Password of {a['account']} {how}: {len(names)} breach(es), "
                 + ", ".join(names[:3]) + (" …" if len(names) > 3 else "")
                 + (f" (latest {a['latest'][:4]})" if a["latest"] else ""))
        out.append({"code": "DW-01" if a["severity"] == "high" else "DW-02", "severity": a["severity"],
                    "category": "Identity", "source": "Dark web monitoring", "subject": a["account"],
                    "title": title, "steps": EXPOSURE_STEPS, "seen": a["first_seen"], "link": "/darkweb"})
    return out


def _prefix(code: str | None) -> str:
    return (code or "EP").split("-")[0]


@router.get("/queue")
def queue(status: str = Query("open", pattern="^(open|closed|all)$"),
          severity: str | None = Query(None, pattern="^(critical|high|medium|low)$"),
          category: str | None = Query(None, max_length=32), q: str | None = Query(None, max_length=100),
          p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """The Alerts page: threats to act on (incidents, with rule code and subject), posture findings, and the
    grouped alert stream of the last 24 hours. One call, filtered here so the counts match the filters."""
    from .. import incidents
    from ..models import Incident
    from .system import _grouped_alerts
    query = select(Incident)
    if status == "open":
        query = query.where(Incident.status.in_(incidents.OPEN), Incident.handled_auto.is_(False))
    elif status == "closed":
        query = query.where(Incident.status.in_(incidents.CLOSED))
    rows = db.execute(query.order_by(Incident.last_seen.desc()).limit(500)).scalars().all()
    needle = (q or "").strip().lower()

    def keep(sev, cat, *text):
        return ((not severity or sev == severity) and (not category or cat == category)
                and (not needle or any(needle in str(t or "").lower() for t in text)))
    threats = []
    for i in rows:
        pre = _prefix(i.code)
        cat = CATEGORY.get(pre, "Endpoint")
        if keep(i.severity, cat, i.code, i.subject, i.title):
            threats.append({"id": i.id, "code": i.code, "severity": i.severity, "category": cat,
                            "source": SOURCE.get(i.code or "", SOURCE.get(pre, "Wazuh")), "subject": i.subject,
                            "title": i.title, "status": i.status, "owner": i.assignee, "alerts": i.alert_count,
                            "first_seen": i.first_seen, "last_seen": i.last_seen})
    threats.sort(key=lambda t: (-SEV_RANK.get(t["severity"], 0), -t["last_seen"].timestamp()))
    findings = [f for f in _findings(db) if keep(f["severity"], f["category"], f["code"], f["subject"], f["title"])]
    stream = [a for a in _grouped_alerts(db, datetime.now(UTC) - timedelta(hours=24), limit=200)
              if keep(a["severity"], None, a["rule_id"], a["agent"], a["rule"])] if not category else []
    counts = {s: sum(1 for i in rows if i.severity == s and i.status in incidents.OPEN)
              for s in ("critical", "high", "medium", "low")}
    return {"counts": counts, "threats": threats, "findings": findings, "alerts": stream,
            "categories": sorted(set(CATEGORY.values()) | {"Active Directory"})}


@router.get("/noise")
def alert_noise(hours: int = Query(24, ge=1, le=168), p: Principal = Depends(require("incidents.read")),
                db: Session = Depends(get_db)):
    """Top rules and agents by alert count (suppressed ones marked), and agent health issues."""
    since = datetime.now(UTC) - timedelta(hours=hours)
    total = db.execute(select(func.count()).select_from(Alert).where(Alert.ts >= since)).scalar_one()
    return {"hours": hours, "total": total, "suppressed": noise.suppressed_count(db, since),
            "top_rules": noise.top_rules(db, since), "top_agents": noise.top_agents(db, since),
            "agent_health": noise.agent_health_issues(db, since),
            "operational": noise.category_issues(db, since, "operational"),
            "protected_groups": noise.protected_groups()}


@router.get("/noise/proposals")
def noise_proposals(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    """The local AI's noise-tuning proposals waiting for a decision, and the latest decided or kept ones."""
    pending = db.execute(select(NoiseProposal).where(NoiseProposal.status == "pending")
                         .order_by(NoiseProposal.count_24h.desc())).scalars().all()
    recent = db.execute(select(NoiseProposal).where(NoiseProposal.status != "pending")
                        .order_by(NoiseProposal.id.desc()).limit(20)).scalars().all()
    return {"pending": [ai_digest.proposal_out(x) for x in pending],
            "recent": [ai_digest.proposal_out(x) for x in recent]}


def _pending_proposal(db: Session, pid: int) -> NoiseProposal:
    x = db.get(NoiseProposal, pid)
    if x is None:
        raise Problem(404, "Proposal not found")
    if x.status != "pending":
        raise Problem(409, "This proposal was already decided")
    return x


@router.post("/noise/proposals/{pid}/accept")
def accept_noise_proposal(pid: int, request: Request, p: Principal = Depends(require("detections.manage")),
                          db: Session = Depends(get_db)):
    """Accepting creates a normal suppression in the person's name (protected alerts still never hide)."""
    x = _pending_proposal(db, pid)
    s = ai_digest.accept_noise(db, x, p.user.username, p.user.id)
    common = {"ip": client_ip(request), "trace_id": getattr(request.state, "trace_id", None)}
    audit.record(db, "alerts.suppression.add", actor_id=p.user.id, actor=p.user.username,
                 object_type="alert_suppression", object_id=str(s.id), **common,
                 details={"rule_id": s.rule_id, "agent_name": s.agent_name, "rule_group": None, "source": s.source,
                          "reason": s.reason, "category": s.category, "ai_noise_proposal": x.id})
    audit.record(db, "alerts.noise_proposal.accept", actor_id=p.user.id, actor=p.user.username,
                 object_type="noise_proposal", object_id=str(x.id), **common,
                 details={"suppression_id": s.id, "rule_id": x.rule_id, "agent_name": x.agent_name})
    db.commit()
    return ai_digest.proposal_out(x)


@router.post("/noise/proposals/{pid}/reject")
def reject_noise_proposal(pid: int, request: Request, p: Principal = Depends(require("detections.manage")),
                          db: Session = Depends(get_db)):
    x = _pending_proposal(db, pid)
    x.status, x.decided_by, x.decided_at = "rejected", p.user.username, datetime.now(UTC)
    audit.record(db, "alerts.noise_proposal.reject", actor_id=p.user.id, actor=p.user.username,
                 object_type="noise_proposal", object_id=str(x.id), ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None),
                 details={"rule_id": x.rule_id, "agent_name": x.agent_name, "reason": x.reason[:300]})
    db.commit()
    return ai_digest.proposal_out(x)


@router.get("/suppressions", response_model=list[SuppressionOut])
def list_suppressions(p: Principal = Depends(require("incidents.read")), db: Session = Depends(get_db)):
    since = datetime.now(UTC) - timedelta(hours=24)
    rows = db.execute(select(AlertSuppression).order_by(AlertSuppression.id)).scalars().all()
    return [_out(db, s, since) for s in rows]


@router.post("/suppressions", response_model=SuppressionOut, status_code=201)
def add_suppression(body: SuppressionIn, request: Request, p: Principal = Depends(require("detections.manage")),
                    db: Session = Depends(get_db)):
    fields = {k: (v.strip() if isinstance(v, str) else v) or None
              for k, v in body.model_dump(include={"rule_id", "agent_name", "rule_group"}).items()}
    if not any(fields.values()):
        raise Problem(400, "Give a rule id, an agent name or a rule group")
    dup = db.execute(select(AlertSuppression.id).where(AlertSuppression.source == body.source, *[
        (getattr(AlertSuppression, k) == v) if v else getattr(AlertSuppression, k).is_(None)
        for k, v in fields.items()])).first()
    if dup:
        raise Problem(409, "An identical suppression already exists")
    s = AlertSuppression(source=body.source, reason=body.reason.strip(), category=body.category,
                         created_by=p.user.username, **fields)
    db.add(s)
    db.flush()
    audit.record(db, "alerts.suppression.add", actor_id=p.user.id, actor=p.user.username,
                 object_type="alert_suppression", object_id=str(s.id), ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None),
                 details={**fields, "source": s.source, "reason": s.reason, "category": s.category})
    db.commit()
    db.refresh(s)
    return _out(db, s, datetime.now(UTC) - timedelta(hours=24))


@router.delete("/suppressions/{sid}", status_code=204)
def remove_suppression(sid: int, request: Request, p: Principal = Depends(require("detections.manage")),
                       db: Session = Depends(get_db)):
    s = db.get(AlertSuppression, sid)
    if s is None:
        raise Problem(404, "Suppression not found")
    details = {"rule_id": s.rule_id, "agent_name": s.agent_name, "rule_group": s.rule_group, "reason": s.reason}
    db.delete(s)
    audit.record(db, "alerts.suppression.remove", actor_id=p.user.id, actor=p.user.username,
                 object_type="alert_suppression", object_id=str(sid), ip=client_ip(request),
                 trace_id=getattr(request.state, "trace_id", None), details=details)
    db.commit()



