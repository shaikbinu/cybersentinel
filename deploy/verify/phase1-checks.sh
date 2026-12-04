#!/usr/bin/env bash
# Phase 1 acceptance checks. Prints PASS/FAIL per check and exits non-zero if any check fails.
# Run on VM2:  sudo deploy/verify/phase1-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }

# Ubuntu 24.04 starts sshd by socket activation, so /run/sshd may be missing and "sshd -T" would fail
install -d -m 0755 /run/sshd
echo "== Host"
chk "Ubuntu 24.04"                          grep -q 'VERSION_ID="24.04"' /etc/os-release
chk "data disk mounted"                     mountpoint -q "$CS_DATA"
chk "ufw active"                            sh -c "ufw status | grep -q 'Status: active'"
chk "SSH password login disabled"           sh -c "sshd -T | grep -qi '^passwordauthentication no'"
chk "SSH root login disabled"               sh -c "sshd -T | grep -qi '^permitrootlogin no'"
chk "time synchronised"                     sh -c "chronyc tracking | grep -q 'Leap status     : Normal'"
chk "auditd running"                        systemctl is-active --quiet auditd
chk "unattended-upgrades enabled"           systemctl is-enabled --quiet unattended-upgrades
chk "nftables guard loaded"                 nft list table inet cs_guard
chk "secrets directory is root-only"        sh -c "[ \$(stat -c %a $CS_SECRETS) = 700 ]"
chk "PKI directory is root-only"            sh -c "[ \$(stat -c %a $CS_PKI) = 700 ]"

echo "== Containers"
for c in cs-openbao cs-postgres cs-opensearch cs-nats cs-valkey cs-nginx cs-squid cs-prometheus cs-alertmanager cs-grafana; do
  chk "$c healthy" sh -c "[ \"\$(docker inspect -f '{{.State.Health.Status}}' $c)\" = healthy ]"
done
chk "no data-zone container publishes a port" sh -c "! docker ps --format '{{.Names}} {{.Ports}}' | grep -E '^cs-(openbao|postgres|opensearch|nats|valkey) .*->'"

echo "== Security of data services"
chk "PostgreSQL rejects non-TLS"            sh -c "docker run --rm --network cs_data --entrypoint psql cybersentinel/postgres:local 'host=postgres user=cs_app dbname=cybersentinel sslmode=disable' -c 'select 1' 2>&1 | grep -qi 'reject\|no pg_hba'"
chk "PostgreSQL accepts TLS + password"     sh -c "docker run --rm --network cs_data -e PGPASSWORD=\$(cat $CS_SECRETS/postgres_app) -v $CS_PKI/postgres/ca.crt:/ca.crt:ro --entrypoint psql cybersentinel/postgres:local 'host=postgres user=cs_app dbname=cybersentinel sslmode=verify-full sslrootcert=/ca.crt' -tAc 'select 1' | grep -q 1"
chk "OpenSearch rejects anonymous"          sh -c "docker exec cs-opensearch curl -s -o /dev/null -w '%{http_code}' --cacert /usr/share/opensearch/config/certs/ca.crt https://localhost:9200/ | grep -q 401"
chk "Valkey default user disabled"          sh -c "docker exec cs-valkey valkey-cli --tls --cacert /certs/ca.crt -h 127.0.0.1 ping 2>&1 | grep -qi 'NOAUTH\|NOPERM\|WRONGPASS\|auth'"
chk "OpenBao answering"                     sh -c "docker exec cs-openbao bao status >/dev/null 2>&1; [ \$? -ne 1 ]"
chk "OpenBao initialised and unsealed"      sh -c "docker exec cs-openbao bao status -format=json | jq -e '.initialized and (.sealed|not)'"

echo "== Network"
chk "HTTPS console answers with valid cert" curl -fsS --resolve "$CS_FQDN:443:$CS_HOST_IP" "https://$CS_FQDN/healthz"
chk "HTTP redirects to HTTPS"               sh -c "curl -s -o /dev/null -w '%{http_code}' --resolve $CS_FQDN:80:$CS_HOST_IP http://$CS_FQDN/ | grep -q 301"
chk "TLS 1.0/1.1 refused"                   sh -c "! openssl s_client -connect $CS_HOST_IP:443 -servername $CS_FQDN -tls1_1 </dev/null 2>/dev/null | grep -q 'Cipher is [A-Z]'"
chk "Ollama only on AI bridge"              sh -c "ss -ltn | grep -q '$CS_AI_BRIDGE_IP:11434' && ! ss -ltn | grep -Eq '(0\.0\.0\.0|\*|127\.0\.0\.1):11434'"
chk "Ollama has no internet access"         sh -c "! systemd-run --quiet --wait --pipe -p IPAddressDeny=any -p IPAddressAllow='localhost $CS_NET_AI' -p User=ollama curl -s --max-time 5 https://ollama.com >/dev/null"
chk "Squid refuses non-allowlisted host"    sh -c "docker run --rm --network cs_app curlimages/curl:8.10.1 -s -o /dev/null -w '%{http_code} %{http_connect}' -x http://172.31.20.10:3128 https://example.com 2>/dev/null | grep -q 403 || docker logs --tail 20 cs-squid 2>&1 | grep -q 'TCP_DENIED'"
chk "app zone has no direct internet"       sh -c "! docker run --rm --network cs_app curlimages/curl:8.10.1 -s --max-time 5 https://example.com"

echo "== Monitoring and backup"
chk "node-exporter health metrics"          sh -c "curl -fsS http://$CS_MGMT_BRIDGE_IP:9100/metrics | grep -q cs_container_present"
chk "Prometheus targets up"                 sh -c "docker exec cs-prometheus wget -qO- 'http://127.0.0.1:9090/api/v1/query?query=min(up)' | grep -q '\"1\"'"
chk "alerting health endpoint"              curl -fsS --resolve "$CS_FQDN:443:$CS_HOST_IP" "https://$CS_FQDN/healthz/alerting"
chk "backup timer active"                   systemctl is-active --quiet cs-backup.timer
chk "PostgreSQL backup within 36 h"         sh -c "[ \$(( \$(date +%s) - \$(cat /var/lib/cybersentinel/backup-postgres.last) )) -lt 129600 ]"
chk "restore test recorded"                 test -s /var/lib/cybersentinel/restore-tests.log

echo
echo "Result: $pass passed, $fail failed"
(( fail == 0 ))
