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
[[ -n ${CS_FORTIGATE_IPS// } ]] && fgt_rule="iifname \"$CS_LAN_IF\" ct state new ct status dnat ct original proto-dst { 6514, 514 } ip saddr != { $(echo "$CS_FORTIGATE_IPS" | tr ' ' ',') } drop"

# AD collector (module 7, step 36): only to the domain controllers, TCP 636 (LDAPS) and 389 (LDAP + StartTLS)
ad_rules=""; conn_set="$CS_SQUID_IP, $CS_WAZUH_CONN_IP"
ad_dcs=${CS_AD_DC_IPS:-}
if [[ -n ${ad_dcs// } ]]; then
  dc_set=$(echo "$ad_dcs" | tr ', ' '\n\n' | grep -v '^$' | paste -sd, -)
  ad_rules="iifname \"cs-edge\" oifname \"$CS_LAN_IF\" ip saddr $CS_AD_CONN_IP ip daddr != { $dc_set } ct state new counter drop
    iifname \"cs-edge\" oifname \"$CS_LAN_IF\" ip saddr $CS_AD_CONN_IP tcp dport != { 389, 636 } ct state new counter drop
    iifname \"cs-edge\" oifname \"$CS_LAN_IF\" ip saddr $CS_AD_CONN_IP meta l4proto != tcp ct state new counter drop"
  conn_set="$conn_set, $CS_AD_CONN_IP"
fi

install -d /etc/cybersentinel
cat > /etc/cybersentinel/cs-guard.nft <<NFT
# Managed by deploy/steps/14-firewall.sh - do not edit by hand.
table inet cs_guard
delete table inet cs_guard
table inet cs_guard {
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
    # connector, which may reach only the Wazuh indexer (9200) and manager API (55000)
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_WAZUH_CONN_IP ip daddr != $CS_WAZUH_IP ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_WAZUH_CONN_IP tcp dport != { 9200, 55000 } ct state new counter drop
    iifname "cs-edge" oifname "$CS_LAN_IF" ip saddr $CS_WAZUH_CONN_IP meta l4proto != tcp ct state new counter drop
    # The AD collector, once step 36 has named the domain controllers
    $ad_rules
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
