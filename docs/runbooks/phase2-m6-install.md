# Phase 2 module 6: AI knowledge search and administration

```bash
cd /opt/cybersentinel/src && git fetch origin claude/project-thread-r0hhg7 && git reset --hard FETCH_HEAD \
  && deploy/steps/30-app.sh && deploy/steps/33-ai-models.sh && deploy/verify/phase2-m6-checks.sh
```

- Step 30: migration 0010 (knowledge index, runbooks), new console pages **AI Analyst** and **AI providers**.
- Step 33: the analyst model is already installed (verified and kept); it adds the embedding model
  `qwen3-embedding:0.6b` (about 640 MB) through the staging Ollama, as approved for module 5.
- The worker indexes CISA KEV and closed incidents within a few minutes; the checks run one round at once.

## Using it

- **AI Analyst** (`ai.investigate`): ask about past incidents, exploited vulnerabilities or runbooks. Answers name
  their sources.
- **AI providers** (`ai.providers.manage`): add the team's runbooks (for example ransomware first steps, who to call
  for a domain-admin compromise). They are indexed within 5 minutes and used in summaries and answers.
- Incident summaries now list the context the model was given (for example a similar resolved incident).

- Runbooks write themselves: after three incidents of the same kind are closed with a resolution, the AI drafts a
  runbook. It appears on the AI providers page as "Draft · AI-generated, unverified" with the incidents it came from.
  A SOC lead or AI administrator reads it, edits if needed and approves it; only then does the AI use it.
  "Draft with AI" drafts one on demand from a title.

No new egress: the embedding model comes from the same registry hosts approved for module 5.
