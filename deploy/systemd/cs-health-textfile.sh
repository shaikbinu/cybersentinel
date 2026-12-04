#!/usr/bin/env bash
# Writes container and host-service health as Prometheus metrics for node-exporter's textfile collector.
set -euo pipefail
out=/var/lib/cybersentinel/textfile/cs_health.prom
tmp=$(mktemp "$out.XXXX")
expected=(cs-openbao cs-postgres cs-opensearch cs-nats cs-valkey cs-nginx cs-squid cs-prometheus cs-alertmanager cs-grafana)
# Application containers are added by phase 2 steps (one name per line)
if [[ -s /etc/cybersentinel/app-containers ]]; then mapfile -t -O ${#expected[@]} expected < /etc/cybersentinel/app-containers; fi
{
  echo "# HELP cs_container_present 1 if the container is running"
  echo "# TYPE cs_container_present gauge"
  echo "# HELP cs_container_healthy 1 if the container health check passes"
  echo "# TYPE cs_container_healthy gauge"
  for c in "${expected[@]}"; do
    state=$(docker inspect -f '{{.State.Status}}' "$c" 2>/dev/null || echo missing)
    health=$(docker inspect -f '{{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$c" 2>/dev/null || echo missing)
    echo "cs_container_present{name=\"$c\"} $([[ $state == running ]] && echo 1 || echo 0)"
    [[ $health == none ]] || echo "cs_container_healthy{name=\"$c\"} $([[ $health == healthy ]] && echo 1 || echo 0)"
  done
  echo "# HELP cs_service_active 1 if the host service is active"
  echo "# TYPE cs_service_active gauge"
  for s in docker ollama cs-guard chrony ufw; do
    echo "cs_service_active{name=\"$s\"} $(systemctl is-active --quiet "$s" && echo 1 || echo 0)"
  done
  for k in postgres restic; do
    f=/var/lib/cybersentinel/backup-$k.last
    [[ -f $f ]] && echo "cs_backup_last_success_timestamp{kind=\"$k\"} $(cat "$f")"
  done
} > "$tmp"
chmod 0644 "$tmp"; mv "$tmp" "$out"
