# Phase 2 module 5: local AI analyst

## 1. API, console and AI Gateway (VM2)

```bash
cd /opt/cybersentinel/src && git fetch origin claude/project-thread-r0hhg7 && git reset --hard FETCH_HEAD \
  && deploy/steps/30-app.sh
```

Migration 0008 (AI audit trail) runs automatically. Step 30 now also starts `cs-ai-gateway`.

## 2. The model

```bash
deploy/steps/33-ai-models.sh && deploy/verify/phase2-m5-checks.sh
```

Step 33 downloads `qwen3:30b` (about 19 GB) in the staging Ollama through Squid, verifies every file by SHA-256,
copies it to the production Ollama (no internet), stops the staging Ollama and asks the model one test question.
On a 32 vCPU host it first gives Ollama CPUs 16-31 and 48G memory (site.env, then step 20). The first answer loads
the model into memory and can take a few minutes; after that answers take tens of seconds.

Another model: `deploy/steps/33-ai-models.sh <name:tag>` (it becomes `CS_AI_MODEL`).

## Using it

New open incidents are summarised automatically within a few minutes (`cs-ai-worker`, one at a time), and again
when an incident doubles in alerts. Incidents > open an incident > **Summarise with local AI** (roles with `ai.investigate`). The summary is labelled
as AI-generated; check it against the alerts below it. Auditors see every AI request and answer at
`/api/v1/ai/requests`. To switch AI off: `CS_AI_ENABLED=false` in site.env and re-run step 30.

## Firewall and egress changes (flagged, approved by SB 4 Dec 2026)

- Squid: the staging Ollama (172.31.41.20) only may reach `registry.ollama.ai` and
  `dd20bb891979d25aebc8bec07b2b3bbc.r2.cloudflarestorage.com` (Ollama's file host). It runs only during step 33.
- The production Ollama and the AI Gateway have no internet access (unchanged).

## Troubleshooting

| Symptom | Cause and fix |
| --- | --- |
| Step 33 "download failed" and lists a refused host | Ollama moved its file host. Send the host name for approval before adding it to `ollama-registry.txt` |
| AI summary "AI Gateway not reachable" | `docker logs cs-ai-gateway`; `systemctl status ollama` |
| "No approved local model installed yet" | Run step 33 |
| Summary takes several minutes | First answer after 30 min idle reloads the model; `journalctl -u ollama` |
