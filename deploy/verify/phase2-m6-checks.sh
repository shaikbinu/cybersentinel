#!/usr/bin/env bash
# Phase 2 module 6 acceptance checks (AI knowledge search, AI Analyst page, AI administration).
# Run on VM2 after step 30 and step 33:  sudo deploy/verify/phase2-m6-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
py() { docker exec cs-api python -c "$1"; }
url="https://$CS_FQDN"
emb=${CS_AI_EMBED_MODEL:-qwen3-embedding:0.6b}

echo "== Knowledge search"
chk "database migrations at head"               sh -c "docker exec cs-api alembic current 2>/dev/null | grep -q '(head)'"
chk "embedding model installed ($emb)"          py "
from cybersentinel import ai
assert ai.status()['embed_model'], ai.status()"
chk "embedding model promoted by checksum"      grep -q "^$emb sha256:" /etc/cybersentinel/ai-models.lock
chk "gateway returns embeddings"                py "
from cybersentinel import ai
m, v = ai.embed(['rootkit detected on a web server'], timeout=60)
assert len(v) == 1 and len(v[0]) >= 256"
chk "knowledge index refreshed (worker)"        docker exec cs-ai-worker python -m cybersentinel.ai_worker --once
chk "CISA KEV indexed"                          py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from intel.knowledge_chunks where source='kev'\")).scalar_one() > 0"
chk "search finds a relevant KEV entry"         py "
from cybersentinel import knowledge
from cybersentinel.db import _sessionmaker
assert knowledge.search(_sessionmaker()(), 'Microsoft Windows remote code execution vulnerability', k=3, min_score=0.2)"

echo "== Console and API"
chk "AI Analyst API needs sign-in (401)"        sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/ai/ask) = 401 ]"
chk "AI admin API needs sign-in (401)"          sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/ai/admin) = 401 ]"
chk "no external AI provider configured"        sh -c "! grep -Eq '^CS_AI_(EXTERNAL|OPENAI|ANTHROPIC)' $CS_SITE_ENV"

echo
py "
from cybersentinel import knowledge
from cybersentinel.db import _sessionmaker
for k, v in knowledge.stats(_sessionmaker()()).items(): print(f\"{v['label']}: {v['documents']} items, {v['chunks']} chunks\")
" 2>/dev/null || true
echo "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
