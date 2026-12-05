#!/usr/bin/env bash
# Step 36 (phase 2, module 7): Active Directory security assessment.
#   deploy/steps/36-ad.sh <DC IP> [<DC IP> ...]      e.g. deploy/steps/36-ad.sh 172.16.30.20 172.16.30.40
#  - records the domain controller addresses in site.env (CS_AD_DC_IPS)
#  - firewall (step 14): the AD collector container (172.31.10.21) may open TCP 636 (LDAPS) and TCP 389
#    (LDAP, upgraded to TLS with StartTLS) to these addresses only. Nothing else is opened: no other host, no
#    other port, no UDP, no internet. Nothing is opened towards this server.
#  - OpenBao (step 34, asks for an administrator login): AppRole "cs-ad" that reads only kv/connectors/active_directory;
#    the threat-intel worker is denied that path
#  - rebuilds and starts the application with the cs-ad collector (step 30)
# The domain, service account and certificate trust are then set in the console: Integrations, Active Directory.
# Re-running with other addresses replaces the list (the console accepts only addresses listed here).
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

[[ $# -ge 1 ]] || die "usage: $0 <domain controller IP> [<domain controller IP> ...]"
dcs=()
for ip in "$@"; do
  for one in ${ip//,/ }; do
    python3 -c 'import ipaddress,sys; a=ipaddress.ip_address(sys.argv[1]); sys.exit(0 if a.version == 4 and a.is_private else 1)' "$one" 2>/dev/null \
      || die "$one is not a private IPv4 address"
    dcs+=("$one")
  done
done
list="${dcs[*]}"
set_site CS_AD_DC_IPS "\"$list\"" "Active Directory domain controllers the AD collector may reach on TCP 636/389 (module 7, step 36)"
export CS_AD_DC_IPS="$list"
ok "domain controllers: $list"

log "OpenBao: AppRole for the AD collector (log in as an OpenBao administrator)"
"$CS_REPO_DIR/deploy/steps/34-integrations.sh"

log "rebuilding and starting the application with the AD collector (includes the firewall update, step 14)"
"$CS_REPO_DIR/deploy/steps/30-app.sh"

wait_healthy cs-ad 30
for ip in "${dcs[@]}"; do
  nft list table inet cs_guard | grep -q "ip saddr $CS_AD_CONN_IP ip daddr != .*$ip" \
    && ok "firewall: collector may reach $ip on TCP 636 and 389 only" || die "firewall rule for $ip missing"
done
for ip in "${dcs[@]}"; do
  for port in 636 389; do
    if docker exec cs-ad python -c "import socket,sys; socket.create_connection((sys.argv[1], int(sys.argv[2])), 5).close()" "$ip" "$port" 2>/dev/null; then
      ok "$ip:$port reachable from the collector"
    else
      warn "$ip:$port not reachable from the collector (fine if you use the other protocol; check the DC's firewall)"
    fi
  done
done
ok "next: console, Integrations, Active Directory, Edit: domain name, service account and password, Test, then trust the certificates"
