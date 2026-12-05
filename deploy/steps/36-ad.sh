#!/usr/bin/env bash
# Step 36 (phase 2, module 7): Active Directory security assessment. Run once:  deploy/steps/36-ad.sh
#  - OpenBao (step 34, asks for an administrator login): AppRole "cs-ad" that reads only
#    kv/connectors/active_directory; the threat-intel worker is denied that path
#  - rebuilds and starts the application with the cs-ad collector (step 30), which also:
#      * updates the firewall (step 14): the collector container (172.31.10.21) may open TCP 636 (LDAPS) and TCP 389
#        (LDAP) only to the addresses in the set "ad_dcs", which starts empty. No other port, no UDP, no internet,
#        nothing new towards this server.
#      * installs cs-firewall-sync (root, every minute): copies the domain controller addresses set on the
#        Integrations page (administrator with a fresh MFA code, audited) into that set, after checking again that
#        they are private IPv4 addresses (at most 4)
# Domain controllers, domain, service account and connection type are then set in the console: Integrations,
# Active Directory. Changing the domain controllers later needs no step on the server.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
[[ $# -eq 0 ]] || warn "domain controller addresses are now set in the console (Integrations, Active Directory); arguments ignored"

log "OpenBao: AppRole for the AD collector (log in as an OpenBao administrator)"
"$CS_REPO_DIR/deploy/steps/34-integrations.sh"

log "rebuilding and starting the application with the AD collector (includes the firewall update, step 14)"
"$CS_REPO_DIR/deploy/steps/30-app.sh"

wait_healthy cs-ad 30
nft list set inet cs_guard ad_dcs >/dev/null && ok "firewall: AD collector limited to the set ad_dcs, TCP 636 and 389" \
  || die "firewall set ad_dcs missing"
systemctl is-active --quiet cs-firewall-sync.timer && ok "cs-firewall-sync timer active" || die "cs-firewall-sync timer not active"
/usr/local/sbin/cs-firewall-sync && ok "firewall in step with the console: $(paste -sd' ' /etc/cybersentinel/ad-dcs.txt 2>/dev/null)"
ok "next: console, Integrations, Active Directory, Edit: domain controllers (asks for your MFA code), domain, connection, service account, then Test"
