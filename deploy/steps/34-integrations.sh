#!/usr/bin/env bash
# Step 34 (phase 2): Integrations page. Lets the console store integration credentials in OpenBao.
#  - asks for an OpenBao administrator login (hidden prompt; nothing is echoed or written in clear)
#  - creates the API's own AppRole "cs-api": it may write and read kv/connectors/* only (credentials entered on the
#    Integrations page; the console never shows them back), and only from the data network
#  - creates the Wazuh connector's read-only AppRole if it does not exist yet, so Wazuh can be set up from the
#    console without step 31
# Run once, then step 30. Re-running is safe; it issues new secret ids.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

docker exec cs-openbao bao status >/dev/null 2>&1 || die "OpenBao is sealed or not running: unseal it first (step 18 unseal)"
read -rp "OpenBao administrator account: " BAO_ADMIN
read -rsp "Password for $BAO_ADMIN: " BAO_PW; echo
TOKEN=$(printf '%s' "$BAO_PW" | docker exec -i cs-openbao bao write -field=token "auth/userpass/login/$BAO_ADMIN" password=- 2>/dev/null) \
  || die "OpenBao login failed"
unset BAO_PW
b() { docker exec -i -e BAO_TOKEN="$TOKEN" cs-openbao bao "$@"; }
bn() { b "$@" </dev/null; }
trap 'bn token revoke -self >/dev/null 2>&1 || true' EXIT

approle() { # name policy-file-content
  local name=$1
  b policy write "$name" - >/dev/null <<<"$2"
  bn write "auth/approle/role/$name" token_policies="$name" token_ttl=10m token_max_ttl=30m \
    secret_id_ttl=0 secret_id_bound_cidrs="$CS_NET_DATA" token_bound_cidrs="$CS_NET_DATA" >/dev/null
}

approle cs-api 'path "kv/data/connectors/*" { capabilities = ["create", "update", "read"] }'
umask 077
bn read -field=role_id auth/approle/role/cs-api/role-id > "$CS_SECRETS/api_bao_role_id"
bn write -f -field=secret_id auth/approle/role/cs-api/secret-id > "$CS_SECRETS/api_bao_secret_id"
chmod 0444 "$CS_SECRETS/api_bao_role_id" "$CS_SECRETS/api_bao_secret_id"   # protected by the 0700 secrets directory
ok "AppRole cs-api created (writes and reads kv/connectors/* only, from the data network only)"

if [[ ! -s $CS_SECRETS/wazuh_role_id || ! -s $CS_SECRETS/wazuh_secret_id ]]; then
  approle cs-wazuh 'path "kv/data/connectors/wazuh" { capabilities = ["read"] }'
  bn read -field=role_id auth/approle/role/cs-wazuh/role-id > "$CS_SECRETS/wazuh_role_id"
  bn write -f -field=secret_id auth/approle/role/cs-wazuh/secret-id > "$CS_SECRETS/wazuh_secret_id"
  chmod 0444 "$CS_SECRETS/wazuh_role_id" "$CS_SECRETS/wazuh_secret_id"
  ok "AppRole cs-wazuh created (reads kv/connectors/wazuh only)"
else
  ok "AppRole cs-wazuh already set up (step 31)"
fi
ok "next: deploy/steps/30-app.sh, then Integrations in the console"
