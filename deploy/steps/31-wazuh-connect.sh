#!/usr/bin/env bash
# Step 31 (phase 2, module 2): connect Cyber Sentinel to Wazuh, read-only.
#  - asks for an OpenBao administrator login and the two read-only Wazuh accounts (hidden prompts;
#    nothing is echoed, written to disk in clear or passed on a command line)
#  - records the SHA-256 fingerprints of the Wazuh indexer and API certificates (certificate pinning)
#  - tests both accounts, then stores everything in OpenBao at kv/connectors/wazuh
#  - creates the connector's own OpenBao AppRole (read access to that one secret only)
# Re-run it to change a password or after Wazuh certificates are renewed. Then run step 30.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
require_set CS_WAZUH_IP

docker exec cs-openbao bao status >/dev/null 2>&1 || die "OpenBao is sealed or not running: unseal it first (step 18 unseal)"

for p in 9200 55000; do
  timeout 5 bash -c "</dev/tcp/$CS_WAZUH_IP/$p" 2>/dev/null || die "Wazuh $CS_WAZUH_IP:$p not reachable from this server"
done
ok "Wazuh $CS_WAZUH_IP reachable on 9200 and 55000"

fp() { # SHA-256 of the certificate the service presents (DER), lower-case hex
  openssl s_client -connect "$CS_WAZUH_IP:$1" -servername "$CS_WAZUH_IP" </dev/null 2>/dev/null \
    | openssl x509 -outform DER 2>/dev/null | sha256sum | cut -d' ' -f1
}
FP_IDX=$(fp 9200); FP_API=$(fp 55000)
[[ ${#FP_IDX} == 64 && ${#FP_API} == 64 ]] || die "could not read the Wazuh certificates"
echo
echo "Wazuh certificate fingerprints (SHA-256). The connector will refuse any other certificate:"
echo "  indexer  $CS_WAZUH_IP:9200   $FP_IDX"
echo "  API      $CS_WAZUH_IP:55000  $FP_API"
echo "To compare, on the Wazuh server run:"
echo "  openssl x509 -in /etc/wazuh-indexer/certs/indexer.pem -outform DER | sha256sum"
echo "  openssl x509 -in /var/ossec/api/configuration/ssl/server.crt -outform DER | sha256sum"
read -rp "Trust these certificates? [y/N] " yn; [[ $yn == [yY] ]] || die "stopped; nothing was stored"

read -rp "Wazuh API user [cybersentinel-ro]: " API_USER; API_USER=${API_USER:-cybersentinel-ro}
read -rsp "Password for $API_USER: " API_PW; echo
read -rp "Wazuh indexer user [cybersentinel_ro]: " IDX_USER; IDX_USER=${IDX_USER:-cybersentinel_ro}
read -rsp "Password for $IDX_USER: " IDX_PW; echo

# curl reads the credentials from a config on stdin, so they never appear in the process list
cfg_user() { local v="$1:$2"; v=${v//\\/\\\\}; v=${v//\"/\\\"}; printf 'user = "%s"\n' "$v"; }
code=$(cfg_user "$API_USER" "$API_PW" | curl -sk -K - -o /dev/null -w '%{http_code}' -X POST \
  "https://$CS_WAZUH_IP:55000/security/user/authenticate")
[[ $code == 200 ]] || die "Wazuh API refused $API_USER (HTTP $code); nothing was stored"
ok "Wazuh API accepts $API_USER"
today=$(date -u +%Y.%m.%d)
resp=$(cfg_user "$IDX_USER" "$IDX_PW" | curl -sk -K - -w '\n%{http_code}' \
  "https://$CS_WAZUH_IP:9200/wazuh-alerts-4.x-$today/_count?ignore_unavailable=true")
code=${resp##*$'\n'}
[[ $code == 200 ]] || die "Wazuh indexer refused $IDX_USER (HTTP $code); nothing was stored"
today_count=$(jq -r '.count // 0' <<< "${resp%$'\n'*}" 2>/dev/null || echo 0)
ok "Wazuh indexer accepts $IDX_USER ($today_count alerts so far today in wazuh-alerts-4.x-$today)"
[[ $today_count != 0 ]] || warn "no alerts in today's index: check the index naming with the Wazuh team"

echo
read -rp "OpenBao administrator account: " BAO_ADMIN
read -rsp "Password for $BAO_ADMIN: " BAO_PW; echo
TOKEN=$(printf '%s' "$BAO_PW" | docker exec -i cs-openbao bao write -field=token "auth/userpass/login/$BAO_ADMIN" password=- 2>/dev/null) \
  || die "OpenBao login failed"
unset BAO_PW
b() { docker exec -i -e BAO_TOKEN="$TOKEN" cs-openbao bao "$@"; }   # for commands that read stdin
bn() { b "$@" </dev/null; }                                          # never touches the terminal input
trap 'bn token revoke -self >/dev/null 2>&1 || true' EXIT

jq -n --arg au "$API_USER" --arg ap "$API_PW" --arg iu "$IDX_USER" --arg ip "$IDX_PW" \
      --arg af "$FP_API" --arg if "$FP_IDX" \
  '{api_user:$au, api_password:$ap, api_fingerprint:$af, indexer_user:$iu, indexer_password:$ip, indexer_fingerprint:$if}' \
  | b kv put kv/connectors/wazuh - >/dev/null
unset API_PW IDX_PW
ok "stored kv/connectors/wazuh in OpenBao"

b policy write cs-wazuh - >/dev/null <<'HCL'
path "kv/data/connectors/wazuh" { capabilities = ["read"] }
path "kv/data/customers/+/connectors/wazuh" { capabilities = ["read"] }
HCL
bn write auth/approle/role/cs-wazuh token_policies=cs-wazuh token_ttl=10m token_max_ttl=30m \
  secret_id_ttl=0 secret_id_bound_cidrs="$CS_NET_DATA" token_bound_cidrs="$CS_NET_DATA" >/dev/null
umask 077
bn read -field=role_id auth/approle/role/cs-wazuh/role-id > "$CS_SECRETS/wazuh_role_id"
bn write -f -field=secret_id auth/approle/role/cs-wazuh/secret-id > "$CS_SECRETS/wazuh_secret_id"
chmod 0444 "$CS_SECRETS/wazuh_role_id" "$CS_SECRETS/wazuh_secret_id"   # protected by the 0700 secrets directory
ok "AppRole cs-wazuh created (reads kv/connectors/wazuh only, from the data network only)"
ok "Wazuh credentials stored. Next: deploy/steps/30-app.sh starts the connector"
