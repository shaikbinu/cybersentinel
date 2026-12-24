#!/usr/bin/env bash
# Step 14: firewall rules on top of the ufw baseline from base step 6.
#  - ufw: host ports (SSH stays as configured; Ollama and node-exporter only from their zone)
#  - nftables table "cs_guard": Docker-published ports and container egress, which ufw cannot see
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
require_set CS_WAZUH_IP CS_LAN_IF

# Host services reachable only from their Docker zone
ufw allow in on cs-ai   from "$CS_GATEWAY_IP" to "$CS_AI_BRIDGE_IP" port 11434 proto tcp comment 'AI Gateway -> Ollama' >/dev/null
ufw allow in on cs-mgmt from "$CS_NET_MGMT" to "$CS_MGMT_BRIDGE_IP" port 9100 proto tcp comment 'Prometheus -> node-exporter' >/dev/null
# 80/443 (and 8443 for MISP, module 4) are served by the NGINX container; the guard below restricts who reaches them.
ufw reload >/dev/null
ok "ufw rules for Ollama and node-exporter"

user_set=$(echo "$CS_USER_NETS" | tr ' ' ',')
fgt_rule=""
if [[ -n ${CS_FORTIGATE_IPS// } ]]; then
  fgt_rule="iifname \"$CS_LAN_IF\" ct state new ct status dnat ct original proto-dst { 6514, 514 } ip saddr != { $(echo "$CS_FORTIGATE_IPS" | tr ' ' ',') } drop"
fi

# AD collector (module 7): only to the domain controllers set on the Integrations page, TCP 636 (LDAPS) and 389.
# The addresses live in the nftables set "ad_dcs"; the root helper cs-firewall-sync updates it every minute and keeps
# the last applied list in /etc/cybersentinel/ad-dcs.txt (re-validated here: private IPv4 only, at most 16 over all clients).
conn_set="$CS_SQUID_IP, $CS_WAZUH_CONN_IP, $CS_AD_CONN_IP, $CS_FGT_CONN_IP, $CS_NDR_CONN_IP, $CS_PAN_CONN_IP, $CS_VEEAM_CONN_IP"
ad_elements=""
if [[ -f /etc/cybersentinel/ad-dcs.txt ]]; then
  ad_list=$(valid_dc_list 16 < /etc/cybersentinel/ad-dcs.txt) || { warn "ad-dcs.txt invalid; starting with no DC allowed"; ad_list=""; }
  if [[ -n $ad_list ]]; then ad_elements="elements = { $(paste -sd, - <<<"$ad_list") }"; fi
fi

# FortiGate and Clear NDR connectors (module 8): only to the address and port pairs set on the Integrations page,
# TCP only. Same helper and state files as the AD list (/etc/cybersentinel/<set>.txt, "IP . PORT" per line).
# Always returns 0: an empty list (no address set yet, e.g. Clear NDR not configured) is a normal state, and under
# "set -e" a non-zero status here stopped the whole step without a message.
lan_elements() { # set-name max
  local f=/etc/cybersentinel/$1.txt list
  [[ -f $f ]] || return 0
  list=$(sed 's/ \. / /' "$f" | valid_target_list "$2") || { warn "$f invalid; starting with no address allowed"; return 0; }
  if [[ -n $list ]]; then echo "elements = { $(paste -sd, - <<<"$list") }"; fi
  return 0
}
fgt_elements=$(lan_elements fgt_targets 2)
ndr_elements=$(lan_elements ndr_targets 1)
pan_elements=$(lan_elements pan_targets 2)
veeam_elements=$(lan_elements veeam_targets 1)

# Wazuh connector: the Wazuh fixed at deployment, plus the Wazuh servers of clients that have their own, set on the
# Integrations page. The addresses live in the set "wazuh_ips"; cs-firewall-sync keeps it and never removes the
# deployment address (wazuh-base.txt). The clients' addresses last applied are in wazuh-ips.txt (private IPv4, at
# most 4, re-validated here).
install -d /etc/cybersentinel
echo "$CS_WAZUH_IP" > /etc/cybersentinel/wazuh-base.txt
wazuh_elements=$CS_WAZUH_IP
if [[ -f /etc/cybersentinel/wazuh-ips.txt ]]; then
  wz_list=$(valid_dc_list < /etc/cybersentinel/wazuh-ips.txt) || { warn "wazuh-ips.txt invalid; only the deployment Wazuh is allowed"; wz_list=""; }
  wz_list=$(grep -vxF "$CS_WAZUH_IP" <<<"$wz_list" || true)
  if [[ -n $wz_list ]]; then wazuh_elements="$wazuh_elements, $(paste -sd, - <<<"$wz_list")"; fi
fi

cat > /etc/cybersentinel/cs-guard.nft <<NFT
# Managed by deploy/steps/14-firewall.sh - do not edit by hand.
table inet cs_guard
delete table inet cs_guard
table inet cs_guard {
  set ad_dcs {
    type ipv4_addr
    $ad_elements
  }
  set wazuh_ips {
    type ipv4_addr
    elements = { $wazuh_elements }
  }
  set fgt_targets {
    type ipv4_addr . inet_service
    $fgt_elements
  }
  set ndr_targets {
    type ipv4_addr . inet_service
    $ndr_elements
  }
  set pan_targets {
    type ipv4_addr . inet_service
    $pan_elements
  }
  set veeam_targets {
    type ipv4_addr . inet_service
    $veeam_elements
  }
  chain forward {
    # priority -1 runs before Docker's own filter rules; this chain only drops.
    type filter hook forward priority -1; policy accept;
    # Published console ports: only user networks. Match only NEW inbound (DNATed) connections: without
    # "ct state new ct status dnat" this also dropped the replies to containers' own outbound HTTPS
    # (Squid egress), whose conntrack original destination port is also 443.
    iifname "$CS_LAN_IF" ct state new ct status dnat ct original proto-dst { 80, 443, 8443 } ip saddr != { $user_set } counter drop
    # Syslog from FortiGate only (stage 2)
    $fgt_rule
    # Any other published port from the LAN is refused
    iifname "$CS_LAN_IF" ct state new ct status dnat ct original proto-dst != { 80, 443, 8443, 6514, 514 } counter drop
    # Egress: only the Squid proxy may leave the edge network for the outside world, plus the Wazuh
    # connector, which may reach only the Wazuh servers in @wazuh_ips: indexer (9200) and manager API (55000)
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_WAZUH_CONN_IP ip daddr != @wazuh_ips ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_WAZUH_CONN_IP tcp dport != { 9200, 55000 } ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_WAZUH_CONN_IP meta l4proto != tcp ct state new counter drop
    # The AD collector: only the domain controllers in @ad_dcs, TCP 389 and 636
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_AD_CONN_IP ip daddr != @ad_dcs ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_AD_CONN_IP tcp dport != { 389, 636 } ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_AD_CONN_IP meta l4proto != tcp ct state new counter drop
    # FortiGate and Clear NDR connectors: only the address and port pairs in their set, TCP only
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_FGT_CONN_IP meta l4proto != tcp ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_FGT_CONN_IP ip daddr . tcp dport != @fgt_targets ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_NDR_CONN_IP meta l4proto != tcp ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_NDR_CONN_IP ip daddr . tcp dport != @ndr_targets ct state new counter drop
    # Palo Alto connector: only the address and port pairs in @pan_targets, TCP only
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_PAN_CONN_IP meta l4proto != tcp ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_PAN_CONN_IP ip daddr . tcp dport != @pan_targets ct state new counter drop
    # Veeam connector: only the address and port pair in @veeam_targets, TCP only
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_VEEAM_CONN_IP meta l4proto != tcp ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_VEEAM_CONN_IP ip daddr . tcp dport != @veeam_targets ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr != { $conn_set } ct state new counter drop
  }
}
NFT
nft -f /etc/cybersentinel/cs-guard.nft
cat > /etc/systemd/system/cs-guard.service <<UNIT
[Unit]
Description=Cyber Sentinel nftables guard for Docker traffic
After=docker.service
Requires=docker.service
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/sbin/nft -f /etc/cybersentinel/cs-guard.nft
ExecStop=/usr/sbin/nft delete table inet cs_guard
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload; systemctl enable --now cs-guard.service >/dev/null
nft list table inet cs_guard >/dev/null && ok "nftables guard loaded and enabled at boot"
