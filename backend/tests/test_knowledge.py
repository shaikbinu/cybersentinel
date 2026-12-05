# ruff: noqa: E501
"""Module 6: knowledge search (RAG) and the AI administration API."""

import json
from datetime import UTC, datetime

import pytest

from cybersentinel import ai, ai_worker, knowledge
from cybersentinel.config import get_settings
from cybersentinel.models import AiRequest, AuditLog, FeedItem, Incident, KnowledgeChunk

from .test_ai import H, _incident, gateway  # noqa: F401 (fixture)

EMBED = "qwen3-embedding:0.6b"


@pytest.fixture
def rag(gateway, monkeypatch):  # noqa: F811
    fake, gw = gateway
    fake.models.append(EMBED)
    monkeypatch.setattr(get_settings(), "ai_embed_model", EMBED)
    knowledge._cache.clear()
    return fake


def _closed_incident(db, title, resolution):
    now = datetime.now(UTC)
    inc = Incident(title=title, severity="high", status="resolved", rule="high_level", dedup_key=title, summary=title,
                   agent_name="web-09", mitre_ids=[], alert_count=3, first_seen=now, last_seen=now, resolution=resolution,
                   closed_at=now)
    db.add(inc)
    db.commit()
    return inc


def test_chunking_keeps_paragraphs_and_cuts_long_ones():
    text = "\n\n".join(["a" * 600, "b" * 600, "c" * 600, "d" * 4000])
    parts = knowledge.chunk(text, 1500)
    assert parts[0] == "a" * 600 + "\n\n" + "b" * 600 and all(len(p) <= 1500 for p in parts)
    assert "".join(parts).count("d") == 4000


def test_index_and_search_past_incidents_kev_and_runbooks(client, login_as, db, rag):
    _closed_incident(db, "Rootkit detected on web-09", "Reimaged the server, rotated credentials")
    _closed_incident(db, "Printer offline in office", "Replaced toner")
    db.add(FeedItem(source="cisa_kev", external_id="CVE-2026-1111", title="CVE-2026-1111 Exchange remote code execution",
                    summary="Exploited", severity="critical", published_at=datetime.now(UTC), retrieved_at=datetime.now(UTC)))
    db.commit()
    login_as(["platform_admin"])
    r = client.post("/api/v1/ai/knowledge/docs", headers=H,
                    json={"title": "Rootkit triage", "body": "When a rootkit is detected isolate the host, collect memory, reimage."})
    assert r.status_code == 201
    assert db.query(AuditLog).filter(AuditLog.action == "knowledge.doc.create").count() == 1
    r = knowledge.refresh(db)
    assert r == {"embedded": 4, "pending": 0, "removed": 0, "model": EMBED}
    assert knowledge.refresh(db)["embedded"] == 0                   # unchanged: nothing re-embedded
    hits = knowledge.search(db, "rootkit detected on a server", k=5, min_score=0.2)
    labels = [h.label() for h in hits]
    assert labels[0] in ("incident #1", "runbook: Rootkit triage") and "incident #2" not in labels[:2]
    did = client.get("/api/v1/ai/knowledge/docs").json()[0]["id"]
    assert client.delete(f"/api/v1/ai/knowledge/docs/{did}", headers=H).status_code == 204
    assert knowledge.refresh(db)["removed"] == 1
    assert db.query(KnowledgeChunk).filter(KnowledgeChunk.source == "runbook").count() == 0


def test_incident_summary_gets_similar_past_incident_as_reference(client, login_as, db, rag):
    inc = _incident(db)          # level 12 alerts "Rule 100" on web-01
    old = _closed_incident(db, "Rule 100 on web-01", "Known admin script, tuned rule")
    knowledge.refresh(db)
    login_as(["soc_analyst"])
    client.post(f"/api/v1/incidents/{inc.id}/ai-summary", headers=H)
    got = client.get(f"/api/v1/incidents/{inc.id}/ai-summary").json()
    assert got["status"] == "ok" and got["refs"][0]["label"] == f"incident #{old.id}"
    sent = rag.calls[0]["messages"][1]["content"]
    assert "<reference_data>" in sent and "Known admin script" in sent
    assert f"incident #{inc.id}\"" not in sent   # never its own record


def test_ask_the_knowledge_base(client, login_as, db, rag):
    _closed_incident(db, "Password spraying against VPN", "Blocked the source range on the FortiGate")
    knowledge.refresh(db)
    rag.answer = json.dumps({"answer": "Last time the source range was blocked on the FortiGate.", "sources": ["incident #1"]})
    login_as(["soc_analyst"])
    r = client.post("/api/v1/ai/ask", headers=H, json={"question": "What did we do about password spraying on the VPN?"})
    assert r.status_code == 202, r.text
    mine = client.get("/api/v1/ai/ask").json()
    assert mine[0]["status"] == "ok" and mine[0]["question"].startswith("What did we do")
    assert mine[0]["response"].endswith("Sources: incident #1") and mine[0]["refs"][0]["label"] == "incident #1"
    assert db.query(AiRequest).one().purpose == ai.PURPOSE_QUESTION


def test_ask_needs_the_embedding_model(client, login_as, db, gateway):  # noqa: F811
    login_as(["soc_analyst"])
    r = client.post("/api/v1/ai/ask", headers=H, json={"question": "Anything about ransomware?"})
    assert r.status_code == 409 and "embedding model" in r.json()["detail"]


def test_worker_indexes_when_idle(db, rag):
    _closed_incident(db, "Old case", "Fixed it properly")
    assert ai_worker.run_once() == "idle"
    assert ai_worker.knowledge_round(force=True)["embedded"] == 1


def test_admin_page_permissions_and_content(client, login_as, db, rag):
    login_as(["soc_analyst"])
    assert client.get("/api/v1/ai/admin").status_code == 403
    assert client.post("/api/v1/ai/knowledge/docs", headers=H, json={"title": "x" * 5, "body": "y" * 30}).status_code == 403
    client.post("/api/v1/auth/logout", headers=H)
    login_as(["ai_admin"])
    d = client.get("/api/v1/ai/admin").json()
    assert d["settings"]["external_providers"] == "off" and d["status"]["embed_model"] == EMBED
    assert set(d["knowledge"]) == {"incident", "kev", "runbook"}
