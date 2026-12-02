#!/usr/bin/env bash
# Step 21: Prometheus, Alertmanager, Grafana, node-exporter and the health textfile timer.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
set -a; source "$CS_REPO_DIR/deploy/images.env"; set +a
cd "$CS_REPO_DIR/deploy/compose" || exit 1

install -d -m 0755 /var/lib/cybersentinel/textfile
install -m 0755 "$CS_REPO_DIR/deploy/systemd/cs-health-textfile.sh" /usr/local/sbin/cs-health-textfile
cat > /etc/systemd/system/cs-health-textfile.service <<'UNIT'
[Unit]
Description=Cyber Sentinel health metrics for node-exporter
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cs-health-textfile
UNIT
cat > /etc/systemd/system/cs-health-textfile.timer <<'UNIT'
[Unit]
Description=Run Cyber Sentinel health metrics every minute
[Timer]
OnBootSec=1min
OnUnitActiveSec=1min
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload; systemctl enable --now cs-health-textfile.timer >/dev/null
/usr/local/sbin/cs-health-textfile

compose -f monitoring.yml pull
mk() { install -d -m 0750 "$1"; chown "$2:$2" "$1"; }
mk /data/prometheus   "$(image_uid "$IMG_PROMETHEUS" nobody)"
mk /data/alertmanager "$(image_uid "$IMG_ALERTMANAGER" nobody)"
mk /data/grafana      "$(image_uid "$IMG_GRAFANA" grafana)"
compose -f monitoring.yml up -d
for c in cs-prometheus cs-alertmanager cs-grafana; do wait_healthy "$c" 24; done
docker restart cs-nginx >/dev/null   # picks up the new upstream names
sleep 5
curl -fsS "http://$CS_MGMT_BRIDGE_IP:9100/metrics" | grep -q cs_container_present && ok "node-exporter serving health metrics"
docker exec cs-prometheus wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=up' | grep -q '"value"' && ok "Prometheus scraping"
ok "Grafana: https://$CS_FQDN/grafana/  user csadmin, password: sudo cat $CS_SECRETS/grafana_admin"
