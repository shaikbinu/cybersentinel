# ADR 0010: Local AI through one audited gateway (module 5)

Status: accepted, 4 Dec 2026 (SB approved model downloads for the staging Ollama; production stays offline)

## Decision

- **AI Gateway** (`cs-ai-gateway`, same image as the API, `cybersentinel.ai_gateway`) is the only component that
  talks to a model. It sits at 172.31.40.10 on the internal `cs_ai` network, the only address UFW lets reach the
  production Ollama (172.31.40.1:11434). The API calls it over `cs_app` with a shared token
  (`secrets/ai_gateway_token`); it serves only the models in `CS_AI_MODEL`, caps prompt size and answer length,
  hides model reasoning, and keeps no state.
- **Audit trail**: every request is a row in `core.ai_requests` (who asked, for which object, the full prompt and its
  SHA-256, the answer, model, token counts, duration) plus an `ai.request` event in the hash-chained audit log.
  Auditors read it with `audit.read`.
- **Prompt safety**: incident data comes from logs an attacker can influence. It is sent as JSON inside
  `<incident_data>` with `<` and `>` escaped, so log text cannot close the block, and the system prompt tells the
  model to treat it as data only. Answers are shown as text, labelled "Local model, verify before acting", and
  nothing is ever done automatically with them.
- **Model**: `qwen3:30b` (Qwen3 30B-A3B, mixture of experts, about 3B parameters active per token, ~19 GB). VM2 has
  32 vCPUs, 125 GiB RAM and no GPU; a mixture-of-experts model answers several times faster on CPU than a dense
  model of similar quality. Step 33 gives Ollama CPUs 16-31 and 48G.
- **Model supply** (ADR 0003): a staging Ollama container (`cs-ollama-stage`, 172.31.41.20 on `cs_ai_stage`) is
  started only while step 33 runs. Squid lets that address alone reach `registry.ollama.ai` and Ollama's file host
  (`deploy/config/squid/ollama-registry.txt`). Each downloaded file is checked against its SHA-256 digest before it
  is copied to the production Ollama, and the manifest digest is written to `/etc/cybersentinel/ai-models.lock`.
- **Automatic summaries** (`cs-ai-worker`): every 30 s it summarises at most one open incident (active in the
  last 3 days, highest severity first) that has no summary yet, or has at least doubled in alerts (and 10 more)
  since its last one, with a 1 hour cooldown, at most 6 automatic summaries per incident per day, and a 15 minute
  pause after a failure. One request at a time; it waits while an analyst's request runs. Recorded as username
  `system`, trigger `auto`. It never blocks ingestion or incident creation, and does nothing while AI is off or
  unavailable. `CS_AI_AUTO_SUMMARY=false` turns only this off; the manual button stays.
- **AI off**: `CS_AI_ENABLED=false` hides AI in the console and refuses AI requests; everything else is unchanged.
  AI never opens, closes or changes incidents.

## Why

SB approved local-first AI with an audit trail, two Ollama instances, and an offline production model server.
One gateway gives one place to enforce the model allowlist and limits, and later the external-provider option
(bring your own key), which needs its own approval and data-category policy.

## Later

External providers through the same gateway; model approval workflow in the console (`ai.models.approve`);
AI-assisted hunting and report drafting.
