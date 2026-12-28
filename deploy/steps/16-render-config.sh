#!/usr/bin/env bash
# Step 16: render service configuration from deploy/templates into /opt/cybersentinel/config.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

export OPENSEARCH_ADMIN_HASH NATS_APP_PASSWORD VALKEY_APP_PASSWORD CS_ALERT_TO CS_SMTP_FROM CS_SMTP_HOST CS_SMTP_PORT CS_SMTP_REQUIRE_TLS
OPENSEARCH_ADMIN_HASH=$(secret opensearch_admin.bcrypt)
NATS_APP_PASSWORD=$(secret nats_app)
VALKEY_APP_PASSWORD=$(secret valkey_app)
export CS_USER_NETS_NGINX CS_ADMIN_NETS_NGINX
CS_USER_NETS_NGINX=$(for n in $CS_USER_NETS; do printf '    allow %s;\n' "$n"; done)
CS_ADMIN_NETS_NGINX=$(for n in $CS_ADMIN_NETS; do printf '    allow %s;\n' "$n"; done)

render() { # template -> destination mode
  local src="$CS_REPO_DIR/deploy/templates/$1" dst="$CS_CONFIG/$2" mode=$3
  [[ -d $(dirname "$dst") ]] || install -d -m 0755 "$(dirname "$dst")"   # never loosen secrets/ (0700)
  envsubst "$(grep -o '\${[A-Z_]*}' "$src" | sort -u | tr -d '\n')" < "$src" > "$dst.tmp"
  install -m "$mode" "$dst.tmp" "$dst"; rm -f "$dst.tmp"
  ok "rendered $2"
}
# Secret-bearing files are 0444 inside the 0755 config dir only when unavoidable; keep them under secrets/
render opensearch-internal_users.yml ../secrets/opensearch-internal_users.yml 0444
render nats.conf                     ../secrets/nats.conf 0444
render valkey-users.acl              ../secrets/valkey-users.acl 0444
if [[ ${CS_SMTP_HOST:-NONE} == NONE || ${CS_ALERT_TO:-NONE} == NONE ]]; then
  install -d -m 0755 "$CS_CONFIG/alertmanager"
  printf '%s\n' '# Alert email not configured yet (CS_SMTP_HOST/CS_ALERT_TO = NONE in site.env).' \
    'route: { receiver: none, group_by: [alertname, instance] }' 'receivers: [ { name: none } ]' \
    > "$CS_CONFIG/alertmanager/alertmanager.yml"
  chmod 0644 "$CS_CONFIG/alertmanager/alertmanager.yml"
  warn "alert email not configured: Alertmanager keeps alerts but sends no email"
else
  render alertmanager.yml              alertmanager/alertmanager.yml 0644
fi
render nginx-cybersentinel.conf      nginx/cybersentinel.conf 0644

# Static configuration copied as-is
cp -r "$CS_REPO_DIR/deploy/config/." "$CS_CONFIG/"
# Integration egress approvals (step 35) are kept on the server only; start with an empty list (comment only).
[[ -e $CS_CONFIG/squid/integration-egress.txt ]] \
  || printf '# Approved by an administrator with deploy/steps/35-egress.sh; one host per line\n' \
     > "$CS_CONFIG/squid/integration-egress.txt"
[[ -e $CS_CONFIG/squid/sentinelone-egress.txt ]] \
  || printf '# SentinelOne console host approved on the Integrations page; written by cs-egress-sync\n' \
     > "$CS_CONFIG/squid/sentinelone-egress.txt"
[[ -e $CS_CONFIG/squid/m365-egress.txt ]] \
  || printf '# Microsoft 365 hosts approved on the Integrations page; written by cs-egress-sync\n' \
     > "$CS_CONFIG/squid/m365-egress.txt"
[[ -e $CS_CONFIG/squid/claude-egress.txt ]] \
  || printf '# Claude API host approved on the Integrations page; written by cs-egress-sync\n' \
     > "$CS_CONFIG/squid/claude-egress.txt"
find "$CS_CONFIG" -type d -exec chmod 0755 {} + ; find "$CS_CONFIG" -type f -exec chmod 0644 {} +
chmod 0700 "$CS_SECRETS" "$CS_PKI"
ok "configuration in $CS_CONFIG"
