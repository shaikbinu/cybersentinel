# ADR 0011: AI knowledge search (RAG) and AI administration (module 6)

Status: accepted, 5 Dec 2026 (module 6 of the approved plan; external providers stay off until SB decides)

## Decision

- **What the AI may look up**, all already inside the deployment: closed incidents with their resolution and
  analyst notes, CISA KEV entries (cs-intel), and runbooks the team writes on the AI providers page. Nothing is
  fetched from the internet for this.
- **Embeddings** come from a second local model, `qwen3-embedding:0.6b` (about 640 MB), installed by step 33 the
  same way as the analyst model (staging Ollama, SHA-256 verified, offline production Ollama). The AI Gateway
  exposes it as `/v1/embed`; it is the only embedding model allowed (`CS_AI_EMBED_MODEL`).
- **Index**: `intel.knowledge_chunks`, text chunks of about 1,500 characters with normalised embeddings stored as
  `real[]`, compared by cosine similarity in the application. The corpus is thousands of chunks, well within that;
  pgvector (installed on VM2) is the upgrade path when it grows. cs-ai-worker keeps the index current when no
  summary is waiting (every 5 minutes, 64 chunks a round), and removes chunks whose source is gone.
- **Use**: incident summaries get up to 4 similar items (never the incident itself) as `<reference_data>`; the AI
  Analyst page answers free questions from up to 6 items and lists the labels it used. Retrieved text is escaped
  JSON marked as data, like incident data. `core.ai_requests.refs` records what each request was given.
- **AI providers page** (`ai.providers.manage`): model and gateway status, knowledge sources and counts, runbook
  editor (audited), 24 h usage. External providers are shown as off; enabling one is a separate, approved change
  (provider, key in OpenBao, allowed data categories, consent), routed through the same gateway and audit trail.

- **AI-drafted runbooks**: once 3 or more incidents of one pattern (same correlation rule, or same Wazuh rule for
  single high-level alerts) are closed with a resolution, cs-ai-worker asks the model to draft a runbook from up to
  10 of them (when to use, triage, response, escalate if, known harmless causes). "Draft with AI" does the same for
  any title from the closed incidents that match it. Drafts are marked AI-generated and unverified, list their
  source incidents, and are **never indexed or used by the AI** until a SOC lead or AI administrator approves them
  (`knowledge.doc.approve` in the audit log with the approver). Rejecting a draft keeps it hidden so the same
  pattern is not drafted again. Migration 0011.

## Why

Analysts want "have we seen this before and what did we do?". Past resolutions and the team's own runbooks are
the most useful context a local model can get, and keeping it inside the deployment keeps the no-egress promise.
