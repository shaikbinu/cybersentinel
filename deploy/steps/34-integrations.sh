#!/usr/bin/env bash
# Step 34 (phase 2): Integrations page. Lets the console store integration credentials in OpenBao.
#  - asks for an OpenBao administrator login (hidden prompt; nothing is echoed or written in clear)
#  - creates the API's own AppRole "cs-api": it may write and read connector credentials only (entered on the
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

# The first customer's credentials are at kv/connectors/<name>, as before there were customers. Every other customer
# has its own branch, kv/customers/<id>/connectors/<name>; in a policy "+" stands for one customer id.
own() { # connector name: a policy that reads this connector's secret only, for every customer
  printf 'path "kv/data/connectors/%s" { capabilities = ["read"] }\n' "$1"
  printf 'path "kv/data/customers/+/connectors/%s" { capabilities = ["read"] }\n' "$1"
}

# Removing an integration on the page deletes its secret with all versions (metadata delete).
approle cs-api 'path "kv/data/connectors/*" { capabilities = ["create", "update", "read"] }
path "kv/metadata/connectors/*" { capabilities = ["delete"] }
path "kv/data/customers/+/connectors/*" { capabilities = ["create", "update", "read"] }
path "kv/metadata/customers/+/connectors/*" { capabilities = ["delete"] }'
issue cs-api api_bao
ok "AppRole cs-api ready (writes, reads and removes connector credentials only, from the data network only)"

# The intel worker reads the API keys of added services, never what belongs to a connector with its own AppRole.
INTEL='path "kv/data/connectors/*" { capabilities = ["read"] }
path "kv/data/customers/+/connectors/*" { capabilities = ["read"] }'
for n in wazuh active_directory fortigate clear_ndr sentinelone m365 paloalto veeam claude; do
  INTEL+=$'\n'"path \"kv/data/connectors/$n\" { capabilities = [\"deny\"] }"
  INTEL+=$'\n'"path \"kv/data/customers/+/connectors/$n\" { capabilities = [\"deny\"] }"
done
approle cs-intel "$INTEL"
issue cs-intel intel_bao
ok "AppRole cs-intel ready (reads API keys of added services; never Wazuh, AD, FortiGate, Clear NDR, SentinelOne, M365, Palo Alto or Veeam)"

# AD collector (module 7): reads only the AD service account and the trusted DC certificates
approle cs-ad "$(own active_directory)"
issue cs-ad ad_bao
ok "AppRole cs-ad ready (reads the active_directory credentials only)"

# FortiGate and Clear NDR connectors (module 8): each reads only its own API token and trusted certificate
approle cs-fortigate "$(own fortigate)"
issue cs-fortigate fortigate_bao
approle cs-ndr "$(own clear_ndr)"
issue cs-ndr ndr_bao
approle cs-s1 "$(own sentinelone)"
issue cs-s1 s1_bao
ok "AppRoles cs-fortigate, cs-ndr and cs-s1 ready (each reads only its own credentials)"
approle cs-m365 "$(own m365)"
issue cs-m365 m365_bao
ok "AppRole cs-m365 ready (reads the m365 credentials only)"
approle cs-paloalto "$(own paloalto)"
issue cs-paloalto pan_bao
ok "AppRole cs-paloalto ready (reads the paloalto credentials only)"
approle cs-veeam "$(own veeam)"
issue cs-veeam veeam_bao
ok "AppRole cs-veeam ready (reads the veeam credentials only)"
# Claude review: the AI worker reads the Claude API key only (one key for the platform), to hand it to the AI Gateway
approle cs-ai 'path "kv/data/connectors/claude" { capabilities = ["read"] }'
issue cs-ai ai_bao
ok "AppRole cs-ai ready (reads the Claude API key only)"

if [[ ! -s $CS_SECRETS/wazuh_role_id || ! -s $CS_SECRETS/wazuh_secret_id ]]; then
  approle cs-wazuh "$(own wazuh)"
  issue cs-wazuh wazuh
  ok "AppRole cs-wazuh created (reads the wazuh credentials only)"
else
  b policy write cs-wazuh - >/dev/null <<<"$(own wazuh)"
  ok "AppRole cs-wazuh already set up (step 31); its policy is up to date"
fi
ok "next: deploy/steps/30-app.sh, then Integrations in the console"
