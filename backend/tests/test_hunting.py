# ruff: noqa: E501
"""Threat Hunting: read-only hunts over stored alerts, free search, permission and audit."""

from datetime import UTC, datetime, timedelta

from cybersentinel import hunting
from cybersentinel.models import Alert, AuditLog, Indicator

H = {"X-CS-Request": "1"}
NOW = datetime.now(UTC)
_n = 0


def _alert(db, rule="Something", *, ago=1, groups=(), mitre=(), agent="PC-01", src=None, level=7, rule_id=None):
    global _n
    _n += 1
    db.add(Alert(source="wazuh", external_id=f"x{_n}", ts=NOW - timedelta(hours=ago), severity="high", level=level,
                 rule_id=rule_id or str(100000 + _n), rule_description=rule, rule_groups=list(groups), mitre_ids=list(mitre),
                 mitre_tactics=[], agent_name=agent, src_ip=src, raw={}))


def test_hunts_find_what_they_describe(db):
    _alert(db, "LSASS memory read by unknown process", mitre=["T1003.001"])
    _alert(db, "Encoded PowerShell command", mitre=["T1059.001"])
    _alert(db, "Old encoded PowerShell", mitre=["T1059.001"], ago=24 * 20)      # outside 7 days
    for _ in range(6):
        _alert(db, "Logon failure", groups=["authentication_failed"], src="203.0.113.9", agent="DC-01")
    _alert(db, "Successful login", groups=["authentication_success"], src="203.0.113.9", agent="DC-01")
    for host in ("PC-01", "PC-02", "PC-03"):
        _alert(db, "Network logon", src="10.0.0.50", agent=host)
    _alert(db, "Blocked connection", src="198.51.100.7", agent="FW")
    db.add(Indicator(source="t", kind="ip", value="198.51.100.7", description="", severity="high", first_seen=NOW, last_seen=NOW))
    db.commit()
    start = hunting.since(7)
    assert [r["rule"] for r in hunting.credential_access(db, start)] == ["LSASS memory read by unknown process"]
    assert [r["rule"] for r in hunting.encoded_powershell(db, start)] == ["Encoded PowerShell command"]
    bf = hunting.brute_force_then_success(db, start)
    assert len(bf) == 1 and bf[0]["note"] == "after 6 failed logins from this address"
    lm = hunting.lateral_movement(db, start)
    assert {r["agent"] for r in lm} == {"PC-01", "PC-02", "PC-03"} and lm[0]["note"] == "3 computers from this address"
    assert [r["src_ip"] for r in hunting.known_bad(db, start)] == ["198.51.100.7"]
    assert len(hunting.encoded_powershell(db, hunting.since(30))) == 2


def test_api_runs_hunts_and_search_and_audits(db, client, login_as):
    _alert(db, "Encoded PowerShell command", mitre=["T1059.001"], agent="PC-07", rule_id="92057")
    _alert(db, "Something else", agent="PC-08")
    db.commit()
    login_as(["soc_analyst"])
    lib = client.get("/api/v1/hunting/hunts").json()
    assert "encoded_powershell" in [h["key"] for h in lib["hunts"]]
    r = client.post("/api/v1/hunting/hunts/encoded_powershell/run?days=7", headers=H)
    assert r.status_code == 200, r.text
    assert [x["agent"] for x in r.json()["rows"]] == ["PC-07"]
    assert client.post("/api/v1/hunting/hunts/nope/run", headers=H).status_code == 404
    s = client.post("/api/v1/hunting/search?mitre=T1059&agent=pc-0", headers=H)
    assert s.status_code == 200 and [x["rule_id"] for x in s.json()["rows"]] == ["92057"]
    assert client.post("/api/v1/hunting/search?mitre=bad", headers=H).status_code == 422
    assert client.post("/api/v1/hunting/search?src_ip=1.2.3.4;drop", headers=H).status_code == 422
    runs = db.query(AuditLog).filter(AuditLog.action == "hunt.run").all()
    assert {a.object_id for a in runs} == {"encoded_powershell", "search"}
    assert any(a.details.get("mitre") == "T1059" for a in runs)


def test_hunting_needs_permission(client, login_as):
    login_as(["customer_viewer"])          # viewers read dashboards; they do not run hunts
    assert client.get("/api/v1/hunting/hunts").status_code == 403
