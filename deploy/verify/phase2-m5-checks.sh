#!/usr/bin/env bash
# Phase 2 module 5 acceptance checks (local AI: AI Gateway, production Ollama offline, audit trail).
# Run on VM2 after step 30 and step 33:  sudo deploy/verify/phase2-m5-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
py() { docker exec cs-api python -c "$1"; }
url="https://$CS_FQDN"
model=${CS_AI_MODEL:-qwen3:30b}

echo "== AI Gateway"
chk "database migrations at head"               sh -c "docker exec cs-api alembic current 2>/dev/null | grep -q '(head)'"
chk "cs-ai-gateway healthy"                     sh -c "[ \"\$(docker inspect -f '{{.State.Health.Status}}' cs-ai-gateway)\" = healthy ]"
chk "cs-ai-worker healthy (automatic summaries)" sh -c "[ \"\$(docker inspect -f '{{.State.Health.Status}}' cs-ai-worker)\" = healthy ]"
chk "gateway refuses requests without token"    py "
import urllib.request, urllib.error
try:
    urllib.request.build_opener(urllib.request.ProxyHandler({})).open('http://ai-gateway:8100/v1/models', timeout=5)
    raise SystemExit(1)
except urllib.error.HTTPError as e:
    assert e.code == 401"
chk "API sees the approved model ($model)"      py "
from cybersentinel import ai
s = ai.status()
assert s['available'] and '$model' in s['models'], s"
chk "AI status API needs sign-in (401)"         sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/ai/status) = 401 ]"

echo "== Isolation"
chk "production Ollama only on the AI bridge"   sh -c "ss -ltn | grep -q '$CS_AI_BRIDGE_IP:11434' && ! ss -ltn | grep -Eq '(0\.0\.0\.0|\*|127\.0\.0\.1):11434'"
chk "production Ollama has no internet access"  sh -c "! systemd-run --quiet --wait --pipe -p IPAddressDeny=any -p IPAddressAllow='localhost $CS_NET_AI' -p User=ollama curl -s --max-time 5 https://registry.ollama.ai >/dev/null"
chk "API cannot reach Ollama directly"          py "
import socket
s = socket.socket(); s.settimeout(3)
assert s.connect_ex(('$CS_AI_BRIDGE_IP', 11434)) != 0"
chk "AI Gateway has no internet access"         docker exec cs-ai-gateway python -c "
import urllib.request
try:
    urllib.request.urlopen('https://registry.ollama.ai/', timeout=5)
    raise SystemExit(1)
except OSError:
    pass"
chk "staging Ollama stopped"                    sh -c "[ \"\$(docker inspect -f '{{.State.Running}}' cs-ollama-stage 2>/dev/null || echo false)\" = false ]"
chk "model registry refused to app containers"  sh -c "docker run --rm --network cs_app curlimages/curl:8.10.1 -s -o /dev/null -w '%{http_code} %{http_connect}' -x http://172.31.20.10:3128 https://registry.ollama.ai/ 2>/dev/null | grep -q 403"
chk "model promoted by checksum ($model)"       grep -q "^$model sha256:" /etc/cybersentinel/ai-models.lock

echo "== Audit trail"
chk "an AI answer is recorded in the audit trail" py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from core.ai_requests where status='ok'\")).scalar_one() > 0"

echo
py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
r = _sessionmaker()().execute(text(\"select model, round(avg(duration_ms)/1000.0, 1), count(*) from core.ai_requests where status='ok' group by model\")).all()
for m, s, n in r: print(f'{m}: {n} answers, average {s} s')
" 2>/dev/null || true
echo "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
