# ruff: noqa: E501
"""Multi-customer separation, the AI: what the AI looks things up in belongs to the customer it comes from, the
worker writes for one customer at a time, and every request is stored (and counted) as its customer's."""

import json
from datetime import UTC, datetime

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from cybersentinel import ai_digest, ai_risk, ai_worker, incidents, knowledge
from cybersentinel.connectors import wazuh
from cybersentinel.db import set_scope
from cybersentinel.models import AiRequest, FeedItem, Incident, KnowledgeChunk, KnowledgeDoc

from .conftest import first_customer, make_customer
from .test_ai import H, gateway  # noqa: F401 (fixture)
from .test_incidents import hit
from .test_knowledge import RUNBOOK, rag  # noqa: F401 (fixture)

BRIEFING = json.dumps({"headline": "One incident needs action.", "summary": "2 alerts, 1 incident.",
                       "priorities": [], "watch": ["Rule 100 on web-01."]})


def _closed(db, customer: int, title: str, resolution: str, key: str | None = None) -> int:
    set_scope(db, customer)
    now = datetime.now(UTC)
    inc = Incident(title=title, severity="high", status="resolved", rule="high_level",
                   dedup_key=key or f"{title}-{customer}", summary=title, agent_name="web-09", mitre_ids=[],
                   alert_count=3, first_seen=now, last_seen=now, resolution=resolution, closed_at=now)
    db.add(inc)
    db.commit()
    iid = inc.id
    db.expunge_all()
    set_scope(db, None)
    return iid


def _open(db, customer: int) -> int:
    """An open incident of this customer (two level 12 alerts "Rule 100" on web-01), already scored."""
    set_scope(db, customer)
    wazuh.store_alerts(db, [hit("100", 12, "web-01", m) for m in (3, 2)])
    incidents.run(db)
    inc = db.query(Incident).filter(Incident.closed_at.is_(None)).one()
    inc.ai_basis = ai_risk.basis(inc)
    db.commit()
    iid = inc.id
    db.expunge_all()
    set_scope(db, None)
    return iid


def _labels(hits) -> set[str]:
    return {h.label() for h in hits}


def test_knowledge_search_never_crosses_customers(db, rag):  # noqa: F811
    a, b = first_customer(db), make_customer(db)
    ours = _closed(db, a, "Rule 100 on web-01", "Known admin script at alphasite, tuned the rule")
    theirs = _closed(db, b, "Rule 100 on web-01", "Malware at betasite, reimaged the server")
    db.add(FeedItem(source="cisa_kev", external_id="CVE-2026-1111", title="CVE-2026-1111 Exchange remote code execution",
                    summary="Exploited", severity="critical", published_at=datetime.now(UTC),
                    retrieved_at=datetime.now(UTC)))
    db.commit()
    assert knowledge.refresh(db)["embedded"] == 3          # one pass as the platform indexes every customer
    owners = db.execute(text("SELECT source, ref, customer_id FROM intel.knowledge_chunks")).all()
    assert {tuple(r) for r in owners} == {("incident", str(ours), a), ("incident", str(theirs), b),
                                          ("kev", "CVE-2026-1111", None)}

    for customer, own, other in ((a, ours, theirs), (b, theirs, ours), (a, ours, theirs)):
        set_scope(db, customer)                             # (a again: what was kept in memory for b is not used)
        found = _labels(knowledge.search(db, "Rule 100 on web-01", k=5, min_score=0.2))
        assert f"incident #{own}" in found and f"incident #{other}" not in found
        assert "CVE-2026-1111" in _labels(knowledge.search(db, "Exchange remote code execution", min_score=0.2))
        assert db.query(KnowledgeChunk).filter(KnowledgeChunk.source == "incident").count() == 1
    set_scope(db, None)
    everything = _labels(knowledge.search(db, "Rule 100 on web-01", k=5, min_score=0.2))
    assert {f"incident #{ours}", f"incident #{theirs}"} <= everything          # provider staff, all customers
    for_b = _labels(knowledge.search(db, "Rule 100 on web-01", k=5, min_score=0.2, customer=b))
    assert f"incident #{theirs}" in for_b and f"incident #{ours}" not in for_b   # ... unless it is about one


def test_a_customers_own_index_pass_leaves_the_others_and_the_shared_texts_alone(db, rag):  # noqa: F811
    a, b = first_customer(db), make_customer(db)
    _closed(db, a, "Rootkit at alphasite", "Reimaged")
    theirs = _closed(db, b, "Rootkit at betasite", "Reimaged")
    db.add(FeedItem(source="cisa_kev", external_id="CVE-2026-2222", title="CVE-2026-2222 VPN bypass", summary="Exploited",
                    severity="critical", published_at=datetime.now(UTC), retrieved_at=datetime.now(UTC)))
    db.commit()
    knowledge.refresh(db)
    set_scope(db, b)
    db.execute(text("UPDATE events.incidents SET resolution = NULL WHERE id = :i"), {"i": theirs})
    db.commit()
    assert knowledge.refresh(db)["removed"] == 1           # its own incident left the index, nothing else did
    set_scope(db, None)
    left = db.execute(text("SELECT source, customer_id FROM intel.knowledge_chunks ORDER BY source")).all()
    assert [tuple(r) for r in left] == [("incident", a), ("kev", None)]


def test_worker_summarises_an_incident_as_its_customer(db, rag):  # noqa: F811
    a, b = first_customer(db), make_customer(db)
    ours = _closed(db, a, "Rule 100 on web-01", "Known admin script at alphasite, tuned the rule")
    theirs = _closed(db, b, "Rule 100 on web-01", "Malware at betasite, reimaged the server")
    knowledge.refresh(db)
    iid = _open(db, b)

    assert ai_worker.run_once() == f"summarised incident {iid}"
    row = db.query(AiRequest).one()
    assert row.customer_id == b and row.status == "ok" and row.trigger == "auto"
    assert [r["label"] for r in row.refs] == [f"incident #{theirs}"]
    sent = rag.calls[0]["messages"][1]["content"]
    assert "betasite" in sent and "alphasite" not in sent and f"incident #{ours}" not in sent
    audited = db.execute(text("SELECT customer_id FROM audit.audit_log WHERE action = 'ai.request'"))
    assert audited.scalars().all() == [b]
    set_scope(db, a)
    assert db.query(AiRequest).count() == 0                 # the other customer never sees the request
    set_scope(db, None)


def test_provider_staff_looking_at_all_customers_get_one_customers_references(client, login_as, db, rag):  # noqa: F811
    a, b = first_customer(db), make_customer(db)
    _closed(db, a, "Rule 100 on web-01", "Known admin script at alphasite, tuned the rule")
    theirs = _closed(db, b, "Rule 100 on web-01", "Malware at betasite, reimaged the server")
    knowledge.refresh(db)
    iid = _open(db, b)
    login_as(["soc_analyst"])                               # provider staff: all customers
    assert client.post(f"/api/v1/incidents/{iid}/ai-summary", headers=H).status_code == 202
    got = client.get(f"/api/v1/incidents/{iid}/ai-summary").json()
    assert got["status"] == "ok" and [r["label"] for r in got["refs"]] == [f"incident #{theirs}"]
    assert "alphasite" not in rag.calls[0]["messages"][1]["content"]
    assert db.query(AiRequest).one().customer_id == b       # stored as the incident's customer's

    # A question, a briefing or a report summary is written for one customer: choose one first.
    r = client.post("/api/v1/ai/ask", headers=H, json={"question": "What did we do about rule 100 on web-01?"})
    assert r.status_code == 409 and "organisation" in r.text
    assert client.post("/api/v1/ai/briefing", headers=H).status_code == 409
    assert client.post("/api/v1/reports/ai-summary?report=posture", headers=H).status_code == 409
    assert db.query(AiRequest).count() == 1


def test_each_customer_gets_its_own_briefing_and_its_use_is_counted(client, login_as, db, gateway):  # noqa: F811
    fake, _ = gateway
    a, b = first_customer(db), make_customer(db)
    _open(db, a)
    _open(db, b)
    fake.answer = BRIEFING
    job = (ai_digest.briefing_job,)
    assert ai_worker.digest_round(force=True, jobs=job) == "soc_briefing daily: ok"
    assert ai_worker.digest_round(force=True, jobs=job) == "soc_briefing daily: ok"   # the other customer's
    assert ai_worker.digest_round(force=True, jobs=job) is None                       # once a day each
    owners = db.execute(text("SELECT customer_id FROM core.ai_requests ORDER BY customer_id")).scalars().all()
    assert owners == [a, b]
    for customer in (a, b):
        set_scope(db, customer)
        assert ai_digest.latest(db, ai_digest.BRIEFING, "daily").customer_id == customer
        assert db.query(AiRequest).one().status == "ok"
        db.expunge_all()
    set_scope(db, None)

    names = dict(db.execute(text("SELECT id, name FROM core.customers")).all())
    login_as(["ai_admin"])
    usage = client.get("/api/v1/ai/admin").json()["usage_30d_by_customer"]
    assert [(u["customer"], u["requests"]) for u in usage] == [(names[a], 1), (names[b], 1)]
    assert all(u["prompt_tokens"] > 0 and u["completion_tokens"] > 0 for u in usage)


def test_each_customer_gets_its_own_runbook_draft_for_the_same_pattern(db, rag):  # noqa: F811
    a, b = first_customer(db), make_customer(db)
    cases = {c: [_closed(db, c, f"Rootkit detected at {site}", f"Reimaged, case {n}", key=f"high_level:510:{site}-0{n}")
                 for n in range(3)] for c, site in ((a, "alphasite"), (b, "betasite"))}
    rag.answer = RUNBOOK
    drafted = {ai_worker.draft_round(force=True), ai_worker.draft_round(force=True)}
    assert ai_worker.draft_round(force=True) is None        # one draft per pattern and customer
    docs = {d.customer_id: d for d in db.query(KnowledgeDoc).all()}
    assert set(docs) == {a, b} and {d.id for d in docs.values()} == drafted
    for c in (a, b):
        assert docs[c].status == "draft" and docs[c].pattern == "high_level:510"
        assert sorted(docs[c].source_incidents) == cases[c]
    for call in rag.calls:                                  # each prompt holds one customer's cases only
        sent = call["messages"][1]["content"]
        assert ("alphasite" in sent) != ("betasite" in sent)
    owners = db.execute(text("SELECT customer_id FROM core.ai_requests ORDER BY customer_id")).scalars().all()
    assert owners == [a, b]
    db.expunge_all()
    set_scope(db, a)
    assert db.query(KnowledgeDoc).one().customer_id == a    # the other customer's draft is not visible
    set_scope(db, None)

def test_a_shared_runbook_is_read_by_every_customer_and_changed_by_none(db):
    a = first_customer(db)
    now = datetime.now(UTC)
    db.add(KnowledgeDoc(title="Phishing triage", body="Check the headers, then the links.", created_by="lead",
                        status="approved", origin="human", created_at=now, updated_at=now))
    db.commit()
    db.expunge_all()
    assert db.execute(text("SELECT customer_id FROM intel.knowledge_docs")).scalars().all() == [None]
    set_scope(db, a)
    assert db.execute(text("SELECT title FROM intel.knowledge_docs")).scalars().all() == ["Phishing triage"]
    with pytest.raises(DBAPIError):
        db.execute(text("UPDATE intel.knowledge_docs SET body = 'changed for everybody'"))
    db.rollback()
    db.add(KnowledgeDoc(title="Our own VPN runbook", body="Call the network team first.", created_by="ciso",
                        status="approved", origin="human", created_at=now, updated_at=now))
    db.commit()
    set_scope(db, None)
    owners = db.execute(text("SELECT title, customer_id FROM intel.knowledge_docs ORDER BY id")).all()
    assert [tuple(r) for r in owners] == [("Phishing triage", None), ("Our own VPN runbook", a)]
