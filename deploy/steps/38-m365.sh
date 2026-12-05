#!/usr/bin/env bash
# Step 38 (phase 2, module 8): Microsoft 365 / Entra ID connector (optional). Run once:  deploy/steps/38-m365.sh
#  - OpenBao (step 34, asks for an OpenBao administrator login): AppRole "cs-m365", reading only kv/connectors/m365;
#    the threat-intel worker is denied that path
#  - cs-m365 (172.31.20.32) reaches the internet only through the egress proxy, and only login.microsoftonline.com and
#    graph.microsoft.com once an administrator approved them on the Integrations page (cs-egress-sync writes its own
#    proxy list). No new firewall rule, no listening port.
#  - rebuilds and starts the application with the connector (step 30)
# Tenant ID, application ID and client secret are then entered in the console: Integrations, Microsoft 365 / Entra ID.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

log "OpenBao: AppRole for the Microsoft 365 connector (log in as an OpenBao administrator)"
"$CS_REPO_DIR/deploy/steps/34-integrations.sh"

log "rebuilding and starting the application with the Microsoft 365 connector"
"$CS_REPO_DIR/deploy/steps/30-app.sh"

wait_healthy cs-m365 30
grep -q 'http_access allow m365_connector m365_egress' "$CS_CONFIG/squid/squid.conf" \
  && ok "egress proxy: cs-m365 limited to its own host list" || die "proxy rule for cs-m365 missing"
/usr/local/sbin/cs-egress-sync && ok "egress lists in step with the console"
ok "next: console, Integrations, Microsoft 365 / Entra ID: tenant ID and application ID, Save, approve the two hosts under Internet access (MFA), then the client secret and Test"
