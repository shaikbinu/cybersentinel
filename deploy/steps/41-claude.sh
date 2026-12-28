#!/usr/bin/env bash
# Step 41 (detection intelligence, stage 1 step 4): Claude review of incidents (optional). Run once:
#   bash deploy/steps/41-claude.sh
#  - OpenBao (step 34, asks for an OpenBao administrator login): AppRole "cs-ai", reading only kv/connectors/claude
#    (the Claude API key); the threat-intel worker is denied that path
#  - cs-ai-gateway (172.31.40.10) reaches the internet only through the egress proxy, and only api.anthropic.com
#    once an administrator approved it on the Integrations page (cs-egress-sync writes its own proxy list).
#    No new firewall rule, no listening port.
#  - rebuilds and starts the application (step 30): the AI Gateway with the Anthropic SDK, the AI worker with
#    its AppRole
# Nothing is sent after this step: the review stays off until the key is entered and both cards are switched on in
# the console (Integrations, AI review).
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

log "OpenBao: AppRole for the Claude review (log in as an OpenBao administrator)"
bash "$CS_REPO_DIR/deploy/steps/34-integrations.sh"

log "rebuilding and starting the application with the Claude review"
bash "$CS_REPO_DIR/deploy/steps/30-app.sh"

wait_healthy cs-ai-gateway 24
[[ -s $CS_SECRETS/ai_bao_role_id && -s $CS_SECRETS/ai_bao_secret_id ]] \
  && ok "AI worker: AppRole for the Claude API key in place" || die "AppRole files for the AI worker are empty"
grep -q 'http_access allow ai_gateway claude_egress' "$CS_CONFIG/squid/squid.conf" \
  && ok "egress proxy: cs-ai-gateway limited to its own host list" || die "proxy rule for cs-ai-gateway missing"
docker exec cs-ai-gateway python -c "import anthropic" \
  && ok "AI Gateway: Anthropic SDK installed" || die "the AI Gateway image has no Anthropic SDK"
/usr/local/sbin/cs-egress-sync && ok "egress lists in step with the console"
ok "next: console, Integrations, AI review: enter the API key on Claude API and switch it on (approves api.anthropic.com), press Test; then, per client, save the written agreement on Claude review of incidents and switch it on"
