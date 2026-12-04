#!/usr/bin/env bash
# Step 12: confirm base steps 1-9 are in place before installing anything.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
require_set CS_FQDN CS_HOST_IP CS_LAN_IF CS_OLLAMA_VERSION CS_TLS_CERT CS_TLS_KEY
if [[ ${CS_SMTP_HOST:-NONE} == NONE || ${CS_ALERT_TO:-NONE} == NONE ]]; then
  warn "alert email not configured (CS_SMTP_HOST/CS_ALERT_TO = NONE); set them later and re-run steps 16 and 21"
fi

. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || die "Ubuntu 24.04 required, found $PRETTY_NAME"; ok "OS $PRETTY_NAME"

ip -br addr show "$CS_LAN_IF" | grep -q "$CS_HOST_IP" || die "$CS_LAN_IF does not carry $CS_HOST_IP"; ok "interface $CS_LAN_IF has $CS_HOST_IP"

mountpoint -q "$CS_DATA" || die "$CS_DATA is not a mounted disk (base step 3)"
install -d -m 0755 "$CS_ROOT"
root_free_gb=$(( $(df --output=avail -k "$CS_ROOT" | tail -1) / 1048576 ))
(( root_free_gb >= 50 )) || die "only ${root_free_gb} GB free for $CS_ROOT (need 50 GB)"
ok "data disk mounted at $CS_DATA; $CS_ROOT has ${root_free_gb} GB free"

systemctl is-active --quiet docker || die "docker is not running (base step 8)"
[[ $(docker info -f '{{.DockerRootDir}}') == "$CS_DATA/docker" ]] || warn "Docker data-root is not $CS_DATA/docker"
docker compose version >/dev/null || die "docker compose plugin missing"
ok "docker $(docker version -f '{{.Server.Version}}'), compose $(docker compose version --short)"

ufw status | grep -q "Status: active" || die "ufw is not active (base step 6)"; ok "ufw active"

(( $(sysctl -n vm.max_map_count) >= 262144 )) || die "vm.max_map_count < 262144 (base step 7)"; ok "vm.max_map_count ok"
[[ $(sysctl -n vm.overcommit_memory) == 1 ]] || warn "vm.overcommit_memory is not 1 (base step 7; Valkey background saves)"

chronyc tracking 2>/dev/null | grep -q "Leap status     : Normal" && ok "time synchronised" || warn "chrony not synchronised yet"

# Certificate checks
[[ -s $CS_TLS_CERT && -s $CS_TLS_KEY ]] || die "certificate or key missing at $CS_TLS_CERT / $CS_TLS_KEY (base step 9)"
c=$(openssl x509 -in "$CS_TLS_CERT" -noout -pubkey | openssl sha256)
k=$(openssl pkey -in "$CS_TLS_KEY" -pubout | openssl sha256)
[[ $c == "$k" ]] || die "certificate and private key do not match"
openssl x509 -in "$CS_TLS_CERT" -noout -checkhost "$CS_FQDN" | grep -q "does match" || die "certificate does not cover $CS_FQDN"
openssl x509 -in "$CS_TLS_CERT" -noout -checkend 2592000 >/dev/null || warn "certificate expires within 30 days"
n=$(grep -c "BEGIN CERTIFICATE" "$CS_TLS_CERT")
(( n >= 2 )) || warn "certificate file has only $n certificate; append the intermediate CA(s) so it is a full chain"
ok "certificate valid for $CS_FQDN, expires $(openssl x509 -in "$CS_TLS_CERT" -noout -enddate | cut -d= -f2)"

# Tools used by later steps
apt-get install -y -qq gettext-base apache2-utils jq curl openssl restic >/dev/null
ok "helper packages installed"

# Reachability of existing systems (warnings only; needed from phase 3)
for p in 55000 9200; do
  timeout 3 bash -c "</dev/tcp/$CS_WAZUH_IP/$p" 2>/dev/null && ok "Wazuh $CS_WAZUH_IP:$p reachable" || warn "Wazuh $CS_WAZUH_IP:$p not reachable yet"
done

install -d -m 0755 "$CS_CONFIG" "$CS_BACKUP"
install -d -m 0700 "$CS_SECRETS" "$CS_PKI"
ok "preflight passed"
