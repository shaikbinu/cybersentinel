#!/usr/bin/env bash
# Step 37 (phase 2, module 8): FortiGate and Clear NDR connectors. Run once:  deploy/steps/37-network.sh
#  - OpenBao (step 34, asks for an OpenBao administrator login): AppRoles "cs-fortigate" and "cs-ndr", each reading
#    only its own kv/connectors/<name>; the threat-intel worker is denied both paths
#  - rebuilds and starts the application with the two connectors (step 30), which also:
#      * updates the firewall (step 14): cs-fortigate (172.31.10.22) and cs-ndr (172.31.10.23) may open TCP only to
#        the address and port pairs in the sets "fgt_targets" and "ndr_targets", which start empty. No UDP, no
#        internet, nothing new towards this server, no new listening port.
#      * keeps cs-firewall-sync (root, every minute), which now also copies the FortiGate and Clear NDR addresses set
#        on the Integrations page (administrator with a fresh MFA code, audited) into those sets
# Addresses, API tokens and options are then set in the console: Integrations, FortiGate / Clear NDR.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

log "OpenBao: AppRoles for the FortiGate and Clear NDR connectors (log in as an OpenBao administrator)"
"$CS_REPO_DIR/deploy/steps/34-integrations.sh"

log "rebuilding and starting the application with the FortiGate and Clear NDR connectors (includes step 14)"
"$CS_REPO_DIR/deploy/steps/30-app.sh"

wait_healthy cs-fortigate 30
wait_healthy cs-ndr 30
for s in fgt_targets ndr_targets; do
  nft list set inet cs_guard "$s" >/dev/null && ok "firewall set $s present" || die "firewall set $s missing"
done
systemctl is-active --quiet cs-firewall-sync.timer && ok "cs-firewall-sync timer active" || die "cs-firewall-sync timer not active"
/usr/local/sbin/cs-firewall-sync && ok "firewall in step with the console"
ok "next: console, Integrations, FortiGate and Clear NDR, Edit: address (asks for your MFA code), Test, trust the certificate, then the API token"
