#!/usr/bin/env bash
# Step 40: Veeam Backup & Replication connector (repositories and immutability). Run once:  deploy/steps/40-veeam.sh
#  - OpenBao (step 34, asks for an OpenBao administrator login): AppRole "cs-veeam", reading only
#    kv/connectors/veeam; the threat-intel worker is denied that path
#  - rebuilds and starts the application with the connector (step 30), which also updates the firewall (step 14):
#    cs-veeam (172.31.10.25) may open TCP only to the address and port pair in the set "veeam_targets", which starts
#    empty. No UDP, no internet, nothing new towards this server, no new listening port.
#  - cs-firewall-sync (root, every minute) copies the Veeam address set on the Integrations page (administrator
#    with a fresh MFA code, audited) into that set
# Then in the console: Integrations, Veeam Backup & Replication, Edit: address (asks for your MFA code), Test, trust
# the certificate, then the user name and password of a Veeam account with the role Veeam Backup Viewer.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

log "OpenBao: AppRole for the Veeam connector (log in as an OpenBao administrator)"
bash "$CS_REPO_DIR/deploy/steps/34-integrations.sh"
[[ -s $CS_SECRETS/veeam_bao_role_id && -s $CS_SECRETS/veeam_bao_secret_id ]] || die "AppRole files for cs-veeam missing"

log "rebuilding and starting the application with the Veeam connector (includes step 14)"
bash "$CS_REPO_DIR/deploy/steps/30-app.sh"

wait_healthy cs-veeam 30
nft list set inet cs_guard veeam_targets >/dev/null && ok "firewall set veeam_targets present" || die "firewall set veeam_targets missing"
systemctl is-active --quiet cs-firewall-sync.timer && ok "cs-firewall-sync timer active" || die "cs-firewall-sync timer not active"
/usr/local/sbin/cs-firewall-sync && ok "firewall in step with the console"
ok "next: console, Integrations, Veeam Backup & Replication, Edit: address (asks for your MFA code), Test, trust the certificate, then the account"
