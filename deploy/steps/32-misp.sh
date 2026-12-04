#!/usr/bin/env bash
# Step 32 (phase 2, module 4): MISP threat-intelligence platform.
#  - generates MISP's database, cache and admin secrets and an API key for the platform (once)
#  - starts MariaDB, Valkey, misp-modules, misp-core and misp-web (deploy/compose/misp.yml)
#  - enables and fetches the CIRCL OSINT feed through the Squid egress proxy (www.circl.lu only)
#  - the cs-intel worker then pulls IDS-flagged indicators from MISP every hour
# MISP's web interface: https://<CS_FQDN>:8443 from the user networks. The first admin password is shown once
# on this terminal: sign in, change it, and never paste it in chat.
# Re-running is safe: secrets are kept, containers are updated to the pinned images.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
set -a; source "$CS_REPO_DIR/deploy/images.env"; set +a
cd "$CS_REPO_DIR/deploy/compose" || exit 1

for d in db configs logs files gnupg; do install -d -m 0750 "$CS_DATA/cybersentinel/misp/$d"; done

make_secret misp_db 32
make_secret misp_db_root 32
make_secret misp_redis 32
make_secret misp_admin_password 24
make_secret misp_api_key 40
admin_email="${CS_MISP_ADMIN_EMAIL:-admin@${CS_FQDN}}"
umask 077
cat > "$CS_SECRETS/misp.env" <<ENV
MARIADB_PASSWORD=$(secret misp_db)
MARIADB_ROOT_PASSWORD=$(secret misp_db_root)
MYSQL_PASSWORD=$(secret misp_db)
REDIS_PASSWORD=$(secret misp_redis)
ADMIN_EMAIL=$admin_email
ADMIN_PASSWORD=$(secret misp_admin_password)
ADMIN_KEY=$(secret misp_api_key)
ENV
chmod 0400 "$CS_SECRETS/misp.env"

log "updating configuration and the firewall guard (port 8443, MISP egress through Squid)"
"$CS_REPO_DIR/deploy/steps/16-render-config.sh"
"$CS_REPO_DIR/deploy/steps/14-firewall.sh"

log "pulling and starting MISP (first start initialises the database and takes a few minutes)"
compose -f misp.yml pull
compose -f misp.yml up -d
wait_healthy cs-misp-db 30
wait_healthy cs-misp-core 60
wait_healthy cs-misp-web 24

log "restarting NGINX (port 8443) and Squid (MISP feed allowlist)"
compose -f edge.yml up -d --force-recreate nginx squid
wait_healthy cs-nginx 24
wait_healthy cs-squid 24

misp_api() { # method path [json]
  docker exec -i cs-intel python - "$@" <<'PY'
import json, sys, urllib.request
method, path = sys.argv[1], sys.argv[2]
body = sys.argv[3].encode() if len(sys.argv) > 3 else None
key = open("/run/secrets/misp_api_key").read().strip()
req = urllib.request.Request("http://misp-web:8080" + path, data=body, method=method, headers={
    "Authorization": key, "Accept": "application/json", "Content-Type": "application/json"})
with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=120) as r:
    print(r.read().decode())
PY
}

log "restarting the threat-feed worker so it can reach MISP with the API key"
compose -f app.yml up -d --force-recreate intel
wait_healthy cs-api 24

for _ in $(seq 1 30); do misp_api GET /servers/getVersion >/dev/null 2>&1 && break; sleep 10; done
misp_api GET /servers/getVersion >/dev/null || die "MISP API not answering; see: docker logs cs-misp-core"
ok "MISP API answers with the platform's key"

log "enabling the CIRCL OSINT feed (fetched through Squid; nothing is sent to CIRCL)"
feed_id=$(misp_api GET /feeds/index | python3 -c '
import json, sys
for f in json.load(sys.stdin):
    f = f.get("Feed", f)
    if "circl.lu/doc/misp/feed-osint" in f.get("url", ""):
        print(f["id"]); break')
if [[ -z $feed_id ]]; then
  warn "CIRCL OSINT feed not found in MISP's default feed list: enable it in MISP under Sync Actions > Feeds"
else
  misp_api POST "/feeds/enable/$feed_id" >/dev/null && ok "CIRCL OSINT feed enabled (id $feed_id)" \
    || warn "could not enable the CIRCL feed; enable it in MISP under Sync Actions > Feeds"
  misp_api POST "/feeds/fetchFromFeed/$feed_id" >/dev/null \
    && ok "first CIRCL fetch queued (MISP workers import it in the background)" \
    || warn "first CIRCL fetch failed; check Squid: docker logs cs-squid | grep circl"
fi

log "first pull of MISP indicators into the platform (empty until MISP has imported the CIRCL feed)"
docker exec cs-intel python -m cybersentinel.feeds --once | grep -E '^misp:' \
  || warn "MISP pull did not run; see: docker logs cs-intel"

echo
ok "MISP is up: https://$CS_FQDN:8443 (from the user networks)"
log "first sign-in: e-mail $admin_email"
log "first password (shown once here, for this terminal only: never paste it in chat or e-mail;"
log "MISP asks you to change it at first sign-in):"
printf '    %s\n' "$(secret misp_admin_password)"
log "then run: deploy/verify/phase2-m4-checks.sh"
