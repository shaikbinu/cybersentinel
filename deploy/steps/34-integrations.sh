#!/usr/bin/env bash
# Step 34 (phase 2): Integrations page. Lets the console store integration credentials in OpenBao.
#  - asks for an OpenBao administrator login (hidden prompt; nothing is echoed or written in clear)
#  - creates the API's own AppRole "cs-api": it may write and read kv/connectors/* only (credentials entered on the
#    Integrations page; the console never shows them back), and only from the data network
#  - creates the intel worker's AppRole "cs-intel": it may read kv/connectors/* except Wazuh (API keys of services
#    added on the Integrations page, such as VirusTotal), from the data network only
#  - creates the AD collector's AppRole "cs-ad" (module 7): reads kv/connectors/active_directory only
#  - creates the FortiGate, Clear NDR and SentinelOne connectors' AppRoles "cs-fortigate", "cs-ndr" and "cs-s1"
#    (module 8): each reads
#    only its own kv/connectors/<name>
#  - creates the Wazuh connector's read-only AppRole if it does not exist yet, so Wazuh can be set up from the
#    console without step 31
# Run once, then step 30. Re-running is safe; it issues new secret ids and updates the policies.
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

umask 077
issue() { # name file-prefix: write the role id and a new secret id (0444, inside the 0700 secrets directory)
  bn read -field=role_id "auth/approle/role/$1/role-id" > "$CS_SECRETS/${2}_role_id"
  bn write -f -field=secret_id "auth/approle/role/$1/secret-id" > "$CS_SECRETS/${2}_secret_id"
  chmod 0444 "$CS_SECRETS/${2}_role_id" "$CS_SECRETS/${2}_secret_id"
}

# Removing an integration on the page deletes its secret with all versions (metadata delete).
approle cs-api 'path "kv/data/connectors/*" { capabilities = ["create", "update", "read"] }
path "kv/metadata/connectors/*" { capabilities = ["delete"] }'
issue cs-api api_bao
ok "AppRole cs-api ready (writes, reads and removes kv/connectors/* only, from the data network only)"

approle cs-intel 'path "kv/data/connectors/*" { capabilities = ["read"] }
path "kv/data/connectors/wazuh" { capabilities = ["deny"] }
path "kv/data/connectors/active_directory" { capabilities = ["deny"] }
path "kv/data/connectors/fortigate" { capabilities = ["deny"] }
path "kv/data/connectors/clear_ndr" { capabilities = ["deny"] }
path "kv/data/connectors/sentinelone" { capabilities = ["deny"] }
path "kv/data/connectors/m365" { capabilities = ["deny"] }
path "kv/data/connectors/paloalto" { capabilities = ["deny"] }
path "kv/data/connectors/veeam" { capabilities = ["deny"] }'
issue cs-intel intel_bao
ok "AppRole cs-intel ready (reads API keys of added services; never Wazuh, AD, FortiGate, Clear NDR, SentinelOne, M365, Palo Alto or Veeam)"

# AD collector (module 7): reads only the AD service account and the trusted DC certificates
approle cs-ad 'path "kv/data/connectors/active_directory" { capabilities = ["read"] }'
issue cs-ad ad_bao
ok "AppRole cs-ad ready (reads kv/connectors/active_directory only)"

# FortiGate and Clear NDR connectors (module 8): each reads only its own API token and trusted certificate
approle cs-fortigate 'path "kv/data/connectors/fortigate" { capabilities = ["read"] }'
issue cs-fortigate fortigate_bao
approle cs-ndr 'path "kv/data/connectors/clear_ndr" { capabilities = ["read"] }'
issue cs-ndr ndr_bao
approle cs-s1 'path "kv/data/connectors/sentinelone" { capabilities = ["read"] }'
issue cs-s1 s1_bao
ok "AppRoles cs-fortigate, cs-ndr and cs-s1 ready (each reads only its own kv/connectors/<name>)"
approle cs-m365 'path "kv/data/connectors/m365" { capabilities = ["read"] }'
issue cs-m365 m365_bao
ok "AppRole cs-m365 ready (reads kv/connectors/m365 only)"
approle cs-paloalto 'path "kv/data/connectors/paloalto" { capabilities = ["read"] }'
issue cs-paloalto pan_bao
ok "AppRole cs-paloalto ready (reads kv/connectors/paloalto only)"
approle cs-veeam 'path "kv/data/connectors/veeam" { capabilities = ["read"] }'
issue cs-veeam veeam_bao
ok "AppRole cs-veeam ready (reads kv/connectors/veeam only)"

if [[ ! -s $CS_SECRETS/wazuh_role_id || ! -s $CS_SECRETS/wazuh_secret_id ]]; then
  approle cs-wazuh 'path "kv/data/connectors/wazuh" { capabilities = ["read"] }'
  issue cs-wazuh wazuh
  ok "AppRole cs-wazuh created (reads kv/connectors/wazuh only)"
else
  ok "AppRole cs-wazuh already set up (step 31)"
fi
ok "next: deploy/steps/30-app.sh, then Integrations in the console"
