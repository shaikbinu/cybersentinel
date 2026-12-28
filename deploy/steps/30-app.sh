#!/usr/bin/env bash
# Step 30 (phase 2): core API, SOC console, threat-feed worker, AI Gateway (module 5) and, once step 31 has
# stored its credentials, the Wazuh connector.
#  - generates the API secret key (once)
#  - builds the console's static files with a pinned Node image and installs them for NGINX
#  - builds and starts the API container (migrations run at start-up)
#  - re-renders the NGINX configuration (API routes, console) and recreates NGINX
# Re-running is safe: it rebuilds and redeploys the current checkout.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
set -a; source "$CS_REPO_DIR/deploy/images.env"; set +a
cd "$CS_REPO_DIR/deploy/compose" || exit 1
# The console shows times in the host's time zone (Asia/Dubai on VM2) unless site.env sets CS_DISPLAY_TIMEZONE.
export CS_DISPLAY_TIMEZONE="${CS_DISPLAY_TIMEZONE:-$(timedatectl show -p Timezone --value 2>/dev/null || echo UTC)}"
# Indicator lookups never send names in the organisation's own domain (tsh.ae for cybersentinel.tsh.ae) outside.
export CS_INTERNAL_DOMAINS="${CS_INTERNAL_DOMAINS:-${CS_FQDN#*.}}"

make_secret api_secret_key 64
make_secret misp_api_key 40   # used by MISP (step 32) and the cs-intel worker; must exist before compose mounts it
make_secret ai_gateway_token 48   # API -> AI Gateway (module 5)
# Integrations page (step 34 fills these); empty files until then, so compose never mounts a directory instead
for f in api_bao_role_id api_bao_secret_id intel_bao_role_id intel_bao_secret_id; do [[ -e $CS_SECRETS/$f ]] || install -m 0444 /dev/null "$CS_SECRETS/$f"; done

log "building the SOC console"
build_dir=$(mktemp -d)
trap 'rm -rf "$build_dir"' EXIT
cp -r "$CS_REPO_DIR/frontend/." "$build_dir/"
rm -rf "$build_dir/node_modules" "$build_dir/dist"
docker run --rm --network host -v "$build_dir:/src" -w /src -e npm_config_update_notifier=false \
  "$IMG_NODE" sh -c 'npm ci --no-audit --no-fund && npm test && npm run build' \
  || die "console build failed"
[[ -s $build_dir/dist/index.html ]] || die "console build produced no index.html"
install -d -m 0755 "$CS_ROOT/console"
rm -rf "$CS_ROOT/console.new"
cp -r "$build_dir/dist" "$CS_ROOT/console.new"
chmod -R a+rX,go-w "$CS_ROOT/console.new"
rm -rf "$CS_ROOT/console.old"
mv "$CS_ROOT/console" "$CS_ROOT/console.old" && mv "$CS_ROOT/console.new" "$CS_ROOT/console"
ok "console installed in $CS_ROOT/console"

log "updating configuration (NGINX routes, egress proxy allowlist for the threat feeds)"
"$CS_REPO_DIR/deploy/steps/16-render-config.sh"

log "updating the firewall guard (container egress rules)"
"$CS_REPO_DIR/deploy/steps/14-firewall.sh"

containers=(cs-api cs-intel cs-ai-gateway cs-ai-worker)
profiles=()
if [[ -s $CS_SECRETS/wazuh_role_id && -s $CS_SECRETS/wazuh_secret_id ]]; then
  profiles+=(wazuh); containers+=(cs-wazuh)
else
  warn "Wazuh connector not started: run step 31 (or step 34) first"
fi
# AD collector (module 7): once step 34 (run by step 36) has issued its AppRole
if [[ -s $CS_SECRETS/ad_bao_role_id && -s $CS_SECRETS/ad_bao_secret_id ]]; then
  profiles+=(ad); containers+=(cs-ad)
fi
# FortiGate and Clear NDR connectors (module 8): once step 34 (run by step 37) has issued their AppRoles
if [[ -s $CS_SECRETS/fortigate_bao_role_id && -s $CS_SECRETS/ndr_bao_role_id && -s $CS_SECRETS/s1_bao_role_id ]]; then
  profiles+=(network); containers+=(cs-fortigate cs-ndr cs-s1)
fi
# Palo Alto connector: once step 34 (run by step 39) has issued its AppRole
if [[ -s $CS_SECRETS/pan_bao_role_id && -s $CS_SECRETS/pan_bao_secret_id ]]; then
  profiles+=(paloalto); containers+=(cs-paloalto)
fi
# Veeam connector: once step 34 (run by step 40) has issued its AppRole
if [[ -s $CS_SECRETS/veeam_bao_role_id && -s $CS_SECRETS/veeam_bao_secret_id ]]; then
  profiles+=(veeam); containers+=(cs-veeam)
fi
# Microsoft 365 / Entra connector (module 8): once step 34 (run by step 38) has issued its AppRole
if [[ -s $CS_SECRETS/m365_bao_role_id && -s $CS_SECRETS/m365_bao_secret_id ]]; then
  profiles+=(m365); containers+=(cs-m365)
fi
# Claude review: the AI worker's AppRole files (step 34, run by step 41). Empty files until then, so that the
# container starts and simply makes no review.
for f in ai_bao_role_id ai_bao_secret_id; do
  [[ -e $CS_SECRETS/$f ]] || install -m 0444 /dev/null "$CS_SECRETS/$f"
done
COMPOSE_PROFILES=$(IFS=,; echo "${profiles[*]}"); export COMPOSE_PROFILES
log "building and starting: ${containers[*]}"
compose -f app.yml build --pull
compose -f app.yml up -d
wait_healthy cs-api 36
wait_healthy cs-ai-gateway 24
printf '%s\n' "${containers[@]}" > /etc/cybersentinel/app-containers
install -m 0755 "$CS_REPO_DIR/deploy/systemd/cs-health-textfile.sh" /usr/local/sbin/cs-health-textfile

# Host helper: copies destinations approved on the Integrations page into the proxy allowlist (every minute)
install -m 0755 "$CS_REPO_DIR/deploy/systemd/cs-egress-sync.sh" /usr/local/sbin/cs-egress-sync
cat > /etc/systemd/system/cs-egress-sync.service <<'UNIT'
[Unit]
Description=Cyber Sentinel: apply approved integration egress hosts to the proxy allowlist
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cs-egress-sync
UNIT
cat > /etc/systemd/system/cs-egress-sync.timer <<'UNIT'
[Unit]
Description=Apply approved integration egress hosts every minute
[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload; systemctl enable --now cs-egress-sync.timer >/dev/null

# Host helper: applies the domain controller, FortiGate and Clear NDR addresses set on the Integrations page to the
# firewall (every minute)
install -m 0755 "$CS_REPO_DIR/deploy/systemd/cs-firewall-sync.sh" /usr/local/sbin/cs-firewall-sync
cat > /etc/systemd/system/cs-firewall-sync.service <<UNIT
[Unit]
Description=Cyber Sentinel: apply connector addresses set on the Integrations page to the firewall
[Service]
Type=oneshot
Environment=CS_LAN_IF=$CS_LAN_IF
ExecStart=/usr/local/sbin/cs-firewall-sync
UNIT
cat > /etc/systemd/system/cs-firewall-sync.timer <<'UNIT'
[Unit]
Description=Apply connector firewall addresses every minute
[Timer]
OnBootSec=2min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload; systemctl enable --now cs-firewall-sync.timer >/dev/null

log "restarting NGINX and the egress proxy with the new configuration"
compose -f edge.yml up -d --force-recreate nginx squid
wait_healthy cs-nginx 24
wait_healthy cs-squid 24
docker exec cs-nginx nginx -t 2>&1 | grep -q successful && ok "nginx configuration valid"

curl -fsS --resolve "$CS_FQDN:443:$CS_HOST_IP" "https://$CS_FQDN/api/v1/health" | grep -q '"status":"ok"' \
  && ok "https://$CS_FQDN/api/v1/health answers" || die "API not reachable through NGINX"
curl -fsS --resolve "$CS_FQDN:443:$CS_HOST_IP" "https://$CS_FQDN/" | grep -q '<div id="root">' \
  && ok "console served at https://$CS_FQDN/" || die "console not served"

if [[ $(docker exec cs-api python -c "
from sqlalchemy import select, func
from cybersentinel.db import _sessionmaker
from cybersentinel.models import User
print(_sessionmaker()().execute(select(func.count()).select_from(User)).scalar_one())") == 0 ]]; then
  warn "no users yet: create the first Platform Administrator with"
  warn "  docker exec -it cs-api python -m cybersentinel.cli create-admin --username <name> --name \"<Full Name>\""
fi
log "fetching the threat feeds now (CISA KEV, NVD) through the restarted egress proxy"
# The worker's own first fetch can run while Squid is being recreated above, so fetch once more here.
docker exec cs-intel python -m cybersentinel.feeds --once || warn "a feed fetch failed; the worker retries every 5 minutes"
docker exec cs-intel python -c "
from sqlalchemy import select
from cybersentinel.db import _sessionmaker
from cybersentinel.models import FeedStatus
for r in _sessionmaker()().execute(select(FeedStatus)).scalars():
    print(f'  {r.source}: items={r.items_total} last_success={r.last_success} error={r.last_error}')" \
  || warn "feed status not available yet; check: docker logs cs-intel"
if [[ ,$COMPOSE_PROFILES, == *,wazuh,* ]]; then
  log "first Wazuh pass (alerts from the last hour at rule level ${CS_WAZUH_MIN_LEVEL:-7}+, agent list)"
  for _ in $(seq 1 12); do [[ $(docker inspect -f '{{.State.Running}}' cs-wazuh 2>/dev/null) == true ]] && break; sleep 5; done
  docker exec cs-wazuh python -m cybersentinel.connectors.wazuh --once \
    || warn "Wazuh pass failed; see the error above and: docker logs cs-wazuh"
fi
ok "application deployed; run deploy/verify/phase2-m1-checks.sh (and phase2-m2-checks.sh once Wazuh is connected)"
