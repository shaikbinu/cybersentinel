"""The score of an incident, factor by factor, and its lane. Fixed rules over the evidence pack; no AI.

Every factor is a line a person can read: what was counted, how many points it added or took away, and the facts
behind it. The points are added up from the incident's severity and kept between 0 and 100.

Lanes:
  fast   Fast path  the evidence confirms it: act now
  alert  Alert      enough points to an attack to tell somebody now
  queue  Queue      a person looks at it in working hours
  drop   Drop       explained and kept for audit; a sample is checked by a person (drop_sample)

The lane never takes an incident away from a person by itself: an incident is only put in Drop when the rule
verdict (verdict.py) already handled it as expected or as a false positive, the evidence leaves its score under 25
and no backups were deleted near it. Anything a person moved back, and anything the verdict leaves open, stays at
Queue or above. Patching jobs are Queue. Fast path needs a hard fact (a confirmed or likely verdict, a known-bad or
malicious indicator, or backups deleted near the incident), not points alone.

In this step the lane is shown and can be filtered on. Who is notified, and when, still follows the existing
verdict and escalation rules.
"""

import time
from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import Text, cast, func, select
from sqlalchemy.orm import Session

from . import evidence
from .db import scope_of
from .models import Incident, IncidentNote

LANES = {"fast": "Fast path", "alert": "Alert", "queue": "Queue", "drop": "Drop"}
BASE = {"critical": 45, "high": 35, "medium": 20, "low": 10}
VERDICT = {"confirmed": 35, "likely": 25, "check": 0, "patch": -10, "expected": -30, "false_positive": -45}
VERDICT_LABEL = {"confirmed": "confirmed malicious", "likely": "likely malicious", "check": "needs a check",
                 "patch": "a patching job, not an attack", "expected": "expected or already stopped",
                 "false_positive": "false positive"}
FAST_AT, ALERT_AT, QUEUE_AT = 80, 55, 25
HANDLED = ("expected", "false_positive")
VERSION = 1                         # raise it when the factors change, so that open incidents are scored again
AGAIN = timedelta(hours=1)          # lookups finish and events are collected after the first scoring
EVERY = 120                         # seconds between passes
PER_PASS = 40
SAMPLE = 10
SAMPLE_DAYS = 7
_last: dict = {}


def _factor(key: str, label: str, points: int, detail: str | None = None) -> dict:
    return {"key": key, "label": label, "points": points, "detail": (detail or "")[:400] or None}


def _tagged(pack: dict, part: str, *tags: str) -> list[dict]:
    for p in pack.get("enrichment") or []:
        if p["key"] == part:
            return [i for i in p["items"] if i.get("tag") in tags]
    return []


def _subjects(items: list[dict], limit: int = 3) -> str:
    names = list(dict.fromkeys(i["subject"] for i in items))
    return ", ".join(names[:limit]) + (f" and {len(names) - limit} more" if len(names) > limit else "")


def factors(inc: Incident, pack: dict) -> list[dict]:
    out = [_factor("severity", f"Severity {inc.severity}", BASE.get(inc.severity, 20))]
    if inc.verdict in VERDICT and VERDICT[inc.verdict]:
        out.append(_factor("verdict", f"Rule verdict: {VERDICT_LABEL[inc.verdict]}", VERDICT[inc.verdict],
                           inc.verdict_reason))
    facts = pack.get("facts") or []
    said: dict[str, dict[str, None]] = {"for": {}, "against": {}}
    for f in facts:
        marks = [c for c in f.get("checks") or [] if c["weight"] in said]
        for c in marks:
            said[c["weight"]].setdefault(c["text"], None)
        if not marks and f.get("weight") in said:
            said[f["weight"]].setdefault(f["text"], None)
    if said["for"]:
        out.append(_factor("facts_for", f"{len(said['for'])} recorded fact(s) point to an attack",
                           min(24, 6 * len(said["for"])), " | ".join(list(said["for"])[:3])))
    if said["against"]:
        out.append(_factor("facts_against", f"{len(said['against'])} recorded fact(s) point away from an attack",
                           -min(15, 5 * len(said["against"])), " | ".join(list(said["against"])[:3])))
    sources = {f.get("source") for f in facts if f.get("in_incident") and f.get("source")}
    if len(sources) >= 2:
        out.append(_factor("sources", f"{len(sources)} independent sources report it", 10,
                           ", ".join(sorted(sources))))

    bad = _tagged(pack, "reputation", "listed", "malicious", "suspicious")
    clean = _tagged(pack, "reputation", "clean")
    if bad:
        out.append(_factor("reputation_bad", f"{len(bad)} known-bad or malicious indicator(s)",
                           min(30, 20 + 5 * (len(bad) - 1)), _subjects(bad)))
    elif clean:
        out.append(_factor("reputation_clean", f"{len(clean)} indicator(s) checked and not malicious",
                           -min(16, 8 * len(clean)), _subjects(clean)))
    exploited = _tagged(pack, "device", "exploited")
    if exploited:
        out.append(_factor("exploited", "A computer involved has a vulnerability that is exploited in the wild", 8,
                           _subjects(exploited)))
    down = _tagged(pack, "device", "agent_down")
    if down:
        out.append(_factor("agent_down", "An agent on a computer involved is not connected", 4, _subjects(down)))
    new = _tagged(pack, "prevalence", "new_rule")
    common = _tagged(pack, "prevalence", "common_rule")
    rules = next((p["items"] for p in pack.get("enrichment") or [] if p["key"] == "prevalence"), [])
    if new:
        out.append(_factor("new_rule", f"{len(new)} rule(s) never fired here in the 30 days before", 8,
                           _subjects(new, 2)))
    elif common and len(common) == len(rules):
        out.append(_factor("common_rule", "Every rule involved fires on many computers here", -10,
                           _subjects(common, 2)))
    tamper = _tagged(pack, "backup", "tamper")
    if tamper:
        out.append(_factor("backup_tamper", "Backups were deleted or their protection changed within 24 hours", 20,
                           tamper[0]["text"]))
    return out


def lane_of(inc: Incident, score: int, fs: list[dict]) -> tuple[str, str]:
    keys = {f["key"] for f in fs}
    hard = inc.verdict in ("confirmed", "likely") or bool(keys & {"reputation_bad", "backup_tamper"})
    if inc.verdict == "patch":
        return "queue", "A vulnerability to patch: planned work, not an attack in progress."
    if score >= FAST_AT and hard:
        return "fast", f"Score {score} with a hard fact behind it: act now."
    if score >= ALERT_AT:
        why = " (not Fast path: no confirmed verdict, known-bad indicator or backup deletion)" \
            if score >= FAST_AT else ""
        return "alert", f"Score {score}: enough points to an attack to tell somebody now{why}."
    if score < QUEUE_AT and inc.verdict in HANDLED and not inc.handled_override and "backup_tamper" not in keys:
        return "drop", (f"Score {score}, and the rule verdict already explains it "
                        f"({VERDICT_LABEL[inc.verdict]}). Kept for audit.")
    if score < QUEUE_AT:
        why = ("a person moved it back" if inc.handled_override
               else "backups were deleted near it" if "backup_tamper" in keys else "no rule explains it away")
        return "queue", f"Score {score}; kept for a person because {why}."
    return "queue", f"Score {score}: a person looks at it in working hours."


def assess(inc: Incident, pack: dict) -> dict:
    fs = factors(inc, pack)
    score = max(0, min(100, sum(f["points"] for f in fs)))
    lane, reason = lane_of(inc, score, fs)
    return {"score": score, "factors": fs, "lane": lane, "lane_reason": reason}


def basis(inc: Incident) -> str:
    return (f"{VERSION}:{inc.severity}:{inc.verdict}:{inc.alert_count}:{int(inc.last_seen.timestamp())}:"
            f"{int(bool(inc.handled_override))}")[:120]


def apply(db: Session, inc: Incident, now: datetime, cache: dict | None = None) -> dict:
    """Score one incident and write the result on it. The caller commits."""
    r = assess(inc, evidence.pack(db, inc, now, cache))
    before = inc.lane
    inc.score, inc.score_factors, inc.lane, inc.lane_reason = r["score"], r["factors"], r["lane"], r["lane_reason"]
    inc.score_basis, inc.score_at = basis(inc), now
    if before and before != r["lane"]:
        db.add(IncidentNote(incident_id=inc.id, author="system", kind="system", ts=now,
                            text=f"Lane: {LANES[before]} → {LANES[r['lane']]}. {r['lane_reason']}"[:4000]))
    return r


def refresh(db: Session, now: datetime | None = None, limit: int = PER_PASS, force: bool = False) -> dict:
    """Score the open incidents that were never scored, changed since, or were scored more than an hour ago; the
    longest-waiting first, a few per pass. Commits."""
    from .incidents import OPEN
    who = scope_of(db)                  # each customer's pass has its own clock: one never starves another
    if not force and time.monotonic() - _last.get(who, -EVERY) < EVERY:
        return {}
    _last[who] = time.monotonic()
    now = now or datetime.now(UTC)
    rows = db.execute(select(Incident).where(Incident.status.in_(OPEN))
                      .order_by(Incident.score_at.asc().nulls_first(), Incident.id.desc()).limit(500)).scalars().all()
    cache: dict = {}
    lanes: Counter = Counter()
    for inc in rows:
        if inc.score_at is not None and inc.score_basis == basis(inc) and now - inc.score_at < AGAIN:
            continue
        if sum(lanes.values()) >= limit:
            break
        lanes[apply(db, inc, now, cache)["lane"]] += 1
    db.commit()
    return {"scored": sum(lanes.values()), **{f"lane_{k}": n for k, n in lanes.items()}}


# --- the Drop lane, checked by a person ----------------------------------------------------------------------------

def lane_counts(db: Session) -> dict:
    from .incidents import OPEN
    rows = dict(db.execute(select(Incident.lane, func.count()).where(Incident.status.in_(OPEN))
                           .group_by(Incident.lane)).all())
    return {"lanes": {k: rows.get(k, 0) for k in LANES}, "unscored": rows.get(None, 0)}


def drop_sample(db: Session, now: datetime | None = None, limit: int = SAMPLE) -> dict:
    """Drop lane incidents of the last week that nobody has checked yet: the same few for everybody (ordered by a
    hash of the id, not by time or severity), with how many were dropped and how the checks went."""
    now = now or datetime.now(UTC)
    since = now - timedelta(days=SAMPLE_DAYS)
    dropped = (Incident.lane == "drop", Incident.last_seen >= since)
    sample = db.execute(select(Incident).where(*dropped, Incident.drop_audit.is_(None))
                        .order_by(func.md5(cast(Incident.id, Text))).limit(limit)).scalars().all()
    total = db.execute(select(func.count()).select_from(Incident).where(*dropped)).scalar_one()
    checked = dict(db.execute(select(Incident.drop_audit, func.count())
                              .where(Incident.drop_audit.is_not(None), Incident.drop_audit_at >= since)
                              .group_by(Incident.drop_audit)).all())
    return {"days": SAMPLE_DAYS, "dropped": total, "agreed": checked.get("agreed", 0),
            "disagreed": checked.get("disagreed", 0), "sample": sample}


def record_drop_audit(db: Session, inc: Incident, who: str, agree: bool, note: str | None,
                      now: datetime | None = None) -> None:
    """A person's answer on a Drop lane incident. Disagreeing puts it back on Needs action, where it is never
    handled or dropped automatically again. The caller audits and commits."""
    now = now or datetime.now(UTC)
    inc.drop_audit, inc.drop_audit_by, inc.drop_audit_at = "agreed" if agree else "disagreed", who[:64], now
    inc.drop_audit_note, inc.updated_at = (note or "").strip()[:500] or None, now
    text = f"Drop lane check: {'agreed' if agree else 'disagreed'}."
    if not agree:
        inc.handled_auto, inc.handled_reason, inc.handled_override = False, None, True
        r = assess(inc, evidence.pack(db, inc, now))
        inc.score, inc.score_factors, inc.lane, inc.lane_reason = r["score"], r["factors"], r["lane"], r["lane_reason"]
        inc.score_basis, inc.score_at = basis(inc), now
        text += f" Back on Needs action, lane {LANES[inc.lane]}; it will not be dropped automatically again."
    if inc.drop_audit_note:
        text += f" {inc.drop_audit_note}"
    db.add(IncidentNote(incident_id=inc.id, author=who[:64], kind="system", ts=now, text=text[:4000]))
