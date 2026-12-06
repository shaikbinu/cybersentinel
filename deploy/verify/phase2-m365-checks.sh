#!/usr/bin/env bash
# Phase 2 module 8 (Microsoft 365 / Entra ID) acceptance checks. Run on VM2 after step 38:
#   sudo deploy/verify/phase2-m365-checks.sh
# The last check needs the console part done (IDs, hosts approved, client secret, admin consent).
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }

chk "cs-m365 running and healthy"                 sh -c "[ \$(docker inspect -f '{{.State.Health.Status}}' cs-m365) = healthy ]"
chk "cs-m365 has the fixed address 172.31.20.32"  sh -c "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' cs-m365 | grep -qw 172.31.20.32"
chk "proxy: cs-m365 limited to its own host list" grep -q 'http_access allow m365_connector m365_egress' "$CS_CONFIG/squid/squid.conf"
chk "proxy list holds only Microsoft hosts"       sh -c "! grep -v '^#' $CS_CONFIG/squid/m365-egress.txt | grep -vqxE 'login\.microsoftonline\.com|graph\.microsoft\.com|manage\.office\.com|'"
chk "cs-m365 has no direct internet access"       docker exec cs-m365 python -c "
import socket
try:
    socket.create_connection(('1.1.1.1', 443), 4).close()
except OSError:
    pass
else:
    raise SystemExit('internet reachable')"
chk "AppRole files present (step 34)"             sh -c "[ -s $CS_SECRETS/m365_bao_role_id ] && [ -s $CS_SECRETS/m365_bao_secret_id ]"
chk "cs-m365 cannot read the AD account"          docker exec cs-m365 python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/active_directory')
except vault.VaultError as e:
    assert '403' in str(e), e
else:
    raise SystemExit('read allowed')"
chk "intel worker cannot read the M365 secret"    docker exec cs-intel python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/m365')
except vault.VaultError as e:
    assert '403' in str(e) or '404' in str(e), e
else:
    raise SystemExit('read allowed')"
chk "Microsoft 365 card available"                docker exec cs-api python -c "
from cybersentinel import integrations as ig
assert ig.BY_NAME['m365'].available"
echo "== After the console part"
chk "connector polled without error"              docker exec cs-api python -c "
from cybersentinel.db import _sessionmaker
from cybersentinel.models import ConnectorStatus
with _sessionmaker()() as db:
    r = db.get(ConnectorStatus, 'm365')
    assert r and r.last_success and not r.last_error, (r and r.last_error)"
echo "passed $pass, failed $fail"
[[ $fail -eq 0 ]]
