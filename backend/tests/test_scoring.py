"""The score engine: the factors counted from the evidence pack, the lane that follows, that open incidents are
scored and scored again when they change, and a person's check of the Drop lane."""

from sqlalchemy import select

from cybersentinel import scoring
from cybersentinel.models import AuditLog, Incident, IncidentNote

from .conftest import H
from .test_evidence import NOW, _alert, _case, _incident


def _inc(severity="high", verdict=None, override=False):
    return Incident(title="x", severity=severity, status="new", rule="single", verdict=verdict,
                    verdict_reason="the rule's reason", handled_override=override)


def _fact(weight="neutral", text="something happened", source="Wazuh", checks=(), in_incident=True):
    return {"weight": weight, "text": text, "source": source, "in_incident": in_incident,
            "checks": [{"weight": w, "text": t} for w, t in checks]}


def _pack(facts=(), **parts):
    return {"facts": list(facts), "enrichment": [
        {"key": key, "items": [{"subject": s, "text": f"about {s}", "tag": tag} for s, tag in items]}
        for key, items in parts.items()]}


def _points(result):
    return {f["key"]: f["points"] for f in result["factors"]}


def test_a_confirmed_incident_with_a_known_bad_indicator_takes_the_fast_path():
    pack = _pack([_fact(source="Wazuh"), _fact(source="FortiGate")], reputation=[("203.0.113.7", "listed")])
    r = scoring.assess(_inc("high", "confirmed"), pack)
    assert _points(r) == {"severity": 35, "verdict": 35, "sources": 10, "reputation_bad": 20}
    assert r["score"] == 100 and r["lane"] == "fast"                        # 35 + 35 + 10 + 20, kept at 100
    verdict = next(f for f in r["factors"] if f["key"] == "verdict")
    assert verdict["label"] == "Rule verdict: confirmed malicious" and verdict["detail"] == "the rule's reason"


def test_points_alone_never_reach_the_fast_path():
    facts = [_fact(checks=[("for", f"sign {n}")]) for n in range(5)] + [_fact(source="Clear NDR")]
    r = scoring.assess(_inc("critical"), _pack(facts, prevalence=[("Rule A (wazuh rule 1)", "new_rule")]))
    assert _points(r) == {"severity": 45, "facts_for": 24, "sources": 10, "new_rule": 8}
    assert r["score"] == 87 and r["lane"] == "alert" and "not Fast path" in r["lane_reason"]
    # the same check on five events counts once, and a stored event outside the incident is no second source
    same = [_fact(checks=[("for", "encoded command")]) for _ in range(5)]
    same.append(_fact(source="FortiGate", in_incident=False))
    assert _points(scoring.assess(_inc("critical"), _pack(same))) == {"severity": 45, "facts_for": 6}


def test_only_what_the_rules_already_explained_is_dropped():
    quiet = _pack([_fact("against", "blocked by the firewall")])
    r = scoring.assess(_inc("medium", "expected"), quiet)
    assert _points(r) == {"severity": 20, "verdict": -30, "facts_against": -5}
    assert r["score"] == 0 and r["lane"] == "drop" and "expected or already stopped" in r["lane_reason"]
    back = scoring.assess(_inc("medium", "expected", override=True), quiet)
    assert back["lane"] == "queue" and "a person moved it back" in back["lane_reason"]
    unexplained = scoring.assess(_inc("low", "check"), quiet)
    assert unexplained["score"] == 5 and unexplained["lane"] == "queue"
    assert "no rule explains it away" in unexplained["lane_reason"]
    tamper = scoring.assess(_inc("low", "false_positive"), _pack(backup=[("Backup server", "tamper")]))
    assert tamper["score"] == 0 and tamper["lane"] == "queue" and "backups were deleted" in tamper["lane_reason"]


def test_the_other_factors_and_the_patch_lane():
    pack = _pack(reputation=[("198.51.100.9", "clean"), ("198.51.100.10", "clean"), ("198.51.100.11", "clean")],
                 device=[("PC-84", "exploited"), ("PC-84", "agent_down"), ("PC-84", None)],
                 prevalence=[("Rule A", "common_rule"), ("Rule B", "common_rule")])
    r = scoring.assess(_inc("high", "check"), pack)
    assert _points(r) == {"severity": 35, "reputation_clean": -16, "exploited": 8, "agent_down": 4, "common_rule": -10}
    assert r["score"] == 21 and r["lane"] == "queue"
    mixed = _pack(prevalence=[("Rule A", "common_rule"), ("Rule B", None)])
    assert "common_rule" not in _points(scoring.assess(_inc(), mixed))      # only when every rule is common
    patch = scoring.assess(_inc("critical", "patch"), _pack(reputation=[("203.0.113.7", "malicious")]))
    assert patch["score"] == 55 and patch["lane"] == "queue" and "patch" in patch["lane_reason"]
    likely = scoring.assess(_inc("high", "likely"), _pack(reputation=[("a", "malicious"), ("b", "suspicious")]))
    assert _points(likely)["reputation_bad"] == 25 and likely["score"] == 85 and likely["lane"] == "fast"


def _handled(db):
    inc = _incident(db, [_alert(db, 20, "Connection to a listed address was blocked")], title="Blocked connection")
    inc.severity, inc.verdict, inc.verdict_reason, inc.handled_auto = "medium", "expected", "It was blocked.", True
    db.commit()
    return inc


def test_open_incidents_are_scored_and_scored_again_when_they_change(db):
    open_case, handled = _case(db), _handled(db)
    closed = _incident(db, [_alert(db, 30, "Old")], status="resolved")
    first = scoring.refresh(db, NOW, force=True)
    assert first["scored"] == 2 and first["lane_drop"] == 1
    for row in (open_case, handled, closed):
        db.refresh(row)
    assert closed.lane is None and closed.score is None
    assert handled.lane == "drop" and handled.score == 0 and handled.score_at == NOW
    assert [f["key"] for f in handled.score_factors][:2] == ["severity", "verdict"]
    assert open_case.lane in ("queue", "alert") and open_case.score >= 25
    assert open_case.score == max(0, min(100, sum(f["points"] for f in open_case.score_factors)))
    assert scoring.refresh(db, NOW, force=True)["scored"] == 0              # nothing changed, scored a moment ago
    assert scoring.refresh(db, NOW) == {}                                   # and not on every pass

    handled.verdict, handled.handled_auto = "likely", False
    db.commit()
    again = scoring.refresh(db, NOW, force=True)
    assert again["scored"] == 1
    db.refresh(handled)
    assert handled.lane == "queue" and handled.score >= 45
    notes = db.execute(select(IncidentNote.text).where(IncidentNote.incident_id == handled.id)).scalars().all()
    assert any(t.startswith("Lane: Drop → Queue.") for t in notes)


def test_a_person_checks_the_drop_lane(client, login_as, db):
    open_case, handled, other = _case(db), _handled(db), _handled(db)
    scoring.refresh(db, NOW, force=True)
    login_as(["customer_viewer"])
    body = client.get("/api/v1/incidents/lanes").json()
    assert body["lanes"]["drop"] == 2 and body["unscored"] == 0 and body["labels"]["fast"] == "Fast path"
    audit = body["drop_audit"]
    assert audit["dropped"] == 2 and audit["agreed"] == 0 and audit["disagreed"] == 0
    assert {i["id"] for i in audit["sample"]} == {handled.id, other.id}
    assert audit["sample"][0]["lane"] == "drop" and audit["sample"][0]["score_factors"]
    assert [i["id"] for i in client.get("/api/v1/incidents?lane=drop").json()] and all(
        i["lane"] == "drop" for i in client.get("/api/v1/incidents?lane=drop").json())
    url = f"/api/v1/incidents/{handled.id}/drop-audit"
    assert client.post(url, json={"agree": False}, headers=H).status_code == 403

    login_as(["soc_analyst"], username="dropcheck")
    assert client.post(f"/api/v1/incidents/{open_case.id}/drop-audit", json={"agree": True},
                       headers=H).status_code == 409                        # not in the Drop lane
    r = client.post(url, json={"agree": False, "note": "The address is ours to watch."}, headers=H)
    assert r.status_code == 200
    out = r.json()
    assert out["drop_audit"] == "disagreed" and out["drop_audit_by"] == "dropcheck" and out["lane"] == "queue"
    assert out["handled_auto"] is False and "a person moved it back" in out["lane_reason"]
    assert client.post(url, json={"agree": True}, headers=H).status_code == 409
    agreed = client.post(f"/api/v1/incidents/{other.id}/drop-audit", json={"agree": True}, headers=H).json()
    assert agreed["drop_audit"] == "agreed" and agreed["lane"] == "drop" and agreed["handled_auto"] is True
    assert client.post(f"/api/v1/incidents/{other.id}/drop-audit", json={"agree": True},
                       headers=H).status_code == 409                        # checked once

    audit = client.get("/api/v1/incidents/lanes").json()["drop_audit"]
    assert audit["sample"] == [] and audit["agreed"] == 1 and audit["disagreed"] == 1 and audit["dropped"] == 1
    assert db.query(AuditLog).filter(AuditLog.action == "incident.drop_audit").count() == 2
    db.expire_all()
    scoring.refresh(db, NOW, force=True)
    db.refresh(handled)
    assert handled.lane == "queue" and handled.handled_override is True     # never dropped automatically again
    notes = db.execute(select(IncidentNote.text).where(IncidentNote.incident_id == handled.id)).scalars().all()
    assert any(t.startswith("Drop lane check: disagreed.") and "ours to watch" in t for t in notes)
