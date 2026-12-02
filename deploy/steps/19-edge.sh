#!/usr/bin/env bash
# Step 19: NGINX with the tsh.ae wildcard certificate, and the Squid egress proxy.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
set -a; source "$CS_REPO_DIR/deploy/images.env"; set +a
cd "$CS_REPO_DIR/deploy/compose" || exit 1

# The key is mounted read-only into NGINX (which reads it as root before dropping privileges)
chmod 0600 "$CS_TLS_KEY"; chmod 0644 "$CS_TLS_CERT"

compose -f edge.yml pull --ignore-buildable
compose -f edge.yml build --pull
compose -f edge.yml up -d
wait_healthy cs-nginx 24
wait_healthy cs-squid 24
docker exec cs-nginx nginx -t 2>&1 | grep -q successful && ok "nginx configuration valid"

curl -fsS --resolve "$CS_FQDN:443:$CS_HOST_IP" "https://$CS_FQDN/healthz" | grep -q ok \
  && ok "https://$CS_FQDN/healthz answers with a trusted certificate" \
  || warn "HTTPS check failed; if the certificate chain is incomplete, append the intermediate CA to $CS_TLS_CERT"
