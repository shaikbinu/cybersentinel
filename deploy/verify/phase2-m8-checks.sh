#!/usr/bin/env bash
# Phase 2 module 8 acceptance checks: FortiGate and Clear NDR connectors (read-only, firewall, OpenBao).
# Run on VM2 after step 37:  sudo deploy/verify/phase2-m8-checks.sh
# The last checks need the console part done (address, certificate trusted, API token).
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }

echo "== Connectors and firewall"
for c in cs-fortigate cs-ndr cs-s1; do
  chk "$c running and healthy"                  sh -c "[ \$(docker inspect -f '{{.State.Health.Status}}' $c) = healthy ]"
done
chk "cs-fortigate has the fixed address $CS_FGT_CONN_IP" sh -c "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' cs-fortigate | grep -qw $CS_FGT_CONN_IP"
chk "cs-ndr has the fixed address $CS_NDR_CONN_IP"       sh -c "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' cs-ndr | grep -qw $CS_NDR_CONN_IP"
chk "firewall: FortiGate connector only to @fgt_targets"  sh -c "nft list table inet cs_guard | grep -q 'ip saddr $CS_FGT_CONN_IP ip daddr . tcp dport != @fgt_targets'"
chk "firewall: Clear NDR connector only to @ndr_targets"  sh -c "nft list table inet cs_guard | grep -q 'ip saddr $CS_NDR_CONN_IP ip daddr . tcp dport != @ndr_targets'"
chk "firewall helper runs cleanly"                        /usr/local/sbin/cs-firewall-sync
chk "proxy: SentinelOne connector limited to its own host list" grep -q 'http_access allow s1_connector s1_egress' /opt/cybersentinel/config/squid/squid.conf
for c in cs-fortigate cs-ndr cs-s1; do
  chk "$c has no direct internet access"                         docker exec "$c" python -c "
import socket
try:
    socket.create_connection(('1.1.1.1', 443), 4).close()
except OSError:
    pass
else:
    raise SystemExit('internet reachable')"
done

echo "== OpenBao"
chk "AppRole files present (step 34)"           sh -c "[ -s $CS_SECRETS/fortigate_bao_role_id ] && [ -s $CS_SECRETS/ndr_bao_role_id ] && [ -s $CS_SECRETS/s1_bao_role_id ]"
chk "FortiGate connector cannot read the AD account" docker exec cs-fortigate python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/active_directory')
except vault.VaultError as e:
    assert '403' in str(e), e
else:
    raise SystemExit('read allowed')"
chk "Clear NDR connector cannot read the FortiGate token" docker exec cs-ndr python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/fortigate')
except vault.VaultError as e:
    assert '403' in str(e), e
else:
    raise SystemExit('read allowed')"
chk "intel worker cannot read the FortiGate token" docker exec cs-intel python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/fortigate')
except vault.VaultError as e:
    assert '403' in str(e) or '404' in str(e), e
else:
    raise SystemExit('read allowed')"

echo "== Console"
chk "console has the FortiGate and Clear NDR cards" docker exec cs-api python -c "
from cybersentinel import integrations as ig
assert all(ig.BY_NAME[n].available for n in ('fortigate', 'clear_ndr', 'sentinelone'))"

echo "== After the console set-up (Integrations: FortiGate, Clear NDR, SentinelOne; skip what you do not use)"
for n in fortigate clear_ndr sentinelone; do
  chk "$n: connection test passed"              docker exec cs-api python -c "
from cybersentinel.db import _sessionmaker
from cybersentinel.models import Integration
r = _sessionmaker()().get(Integration, '$n')
assert r and (r.test_result or {}).get('ok'), (r.test_result if r else None)"
  chk "$n: collecting"                           docker exec cs-api python -c "
from cybersentinel.db import _sessionmaker
from cybersentinel.models import ConnectorStatus
c = _sessionmaker()().get(ConnectorStatus, '$n')
assert c and c.last_success and not c.last_error, (c.last_error if c else None)"
done

echo
echo "$pass passed, $fail failed"
[[ $fail -eq 0 ]]
