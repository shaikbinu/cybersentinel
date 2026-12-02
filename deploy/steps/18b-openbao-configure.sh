#!/usr/bin/env bash
# Step 18b: basic OpenBao configuration with the initial root token, then revoke it.
# Usage: sudo deploy/steps/18b-openbao-configure.sh   (prompts for the root token; nothing is stored)
source "$(dirname "$0")/../lib/common.sh"
require_root
read -rsp "Initial root token: " TOKEN; echo
b() { docker exec -e BAO_TOKEN="$TOKEN" cs-openbao bao "$@"; }

b secrets list -format=json | jq -e '."kv/"' >/dev/null 2>&1 || b secrets enable -path=kv -version=2 kv
b audit list -format=json | jq -e '."file/"' >/dev/null 2>&1 || b audit enable file file_path=/openbao/data/audit.log
b auth list -format=json | jq -e '."approle/"' >/dev/null 2>&1 || b auth enable approle

# Copy the generated service credentials into OpenBao (files stay as the phase 1 runtime source)
for s in postgres_admin postgres_app opensearch_admin valkey_app nats_app grafana_admin restic; do
  docker exec -i -e BAO_TOKEN="$TOKEN" cs-openbao bao kv put "kv/platform/$s" value=- < "$CS_SECRETS/$s" >/dev/null
  ok "stored kv/platform/$s"
done

# Admin policy for named administrators (userpass), so the root token is no longer needed
docker exec -i -e BAO_TOKEN="$TOKEN" cs-openbao bao policy write cs-admin - <<'HCL' >/dev/null
path "*" { capabilities = ["create", "read", "update", "delete", "list", "sudo"] }
HCL
b auth list -format=json | jq -e '."userpass/"' >/dev/null 2>&1 || b auth enable userpass
read -rp "Name for the first OpenBao administrator account: " ADMIN
read -rsp "Password for $ADMIN (min 16 chars): " PW; echo
(( ${#PW} >= 16 )) || die "password too short"
b write "auth/userpass/users/$ADMIN" password="$PW" token_policies=cs-admin >/dev/null
ok "administrator $ADMIN created"

b token revoke -self >/dev/null
ok "root token revoked. Generate a new one only in an emergency with 'bao operator generate-root' and 3 custodians."
