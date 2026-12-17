#!/usr/bin/env bash
# Step 39: Palo Alto firewall connector. Run once:  deploy/steps/39-paloalto.sh
#  - OpenBao (step 34, asks for an OpenBao administrator login): AppRole "cs-paloalto", reading only
#    kv/connectors/paloalto; the threat-intel worker is denied that path
#  - rebuilds and starts the application with the connector (step 30), which also updates the firewall (step 14):
#    cs-paloalto (172.31.10.24) may open TCP only to the address and port pairs in the set "pan_targets", which starts
#    empty. No UDP, no internet, nothing new towards this server, no new listening port.
#  - cs-firewall-sync (root, every minute) copies the Palo Alto address set on the Integrations page (administrator
#    with a fresh MFA code, audited) into that set
# Then in the console: Integrations, Palo Alto firewall, Edit: address (asks for your MFA code), Test, trust the
# certificate, then the XML API key of a read-only administrator.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

log "OpenBao: AppRole for the Palo Alto connector (log in as an OpenBao administrator)"
bash "$CS_REPO_DIR/deploy/steps/34-integrations.sh"
[[ -s $CS_SECRETS/pan_bao_role_id && -s $CS_SECRETS/pan_bao_secret_id ]] || die "AppRole files for cs-paloalto missing"

log "rebuilding and starting the application with the Palo Alto connector (includes step 14)"
bash "$CS_REPO_DIR/deploy/steps/30-app.sh"

wait_healthy cs-paloalto 30
nft list set inet cs_guard pan_targets >/dev/null && ok "firewall set pan_targets present" || die "firewall set pan_targets missing"
systemctl is-active --quiet cs-firewall-sync.timer && ok "cs-firewall-sync timer active" || die "cs-firewall-sync timer not active"
/usr/local/sbin/cs-firewall-sync && ok "firewall in step with the console"
ok "next: console, Integrations, Palo Alto firewall, Edit: address (asks for your MFA code), Test, trust the certificate, then the XML API key"
