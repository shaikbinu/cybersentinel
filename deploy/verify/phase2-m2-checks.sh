#!/usr/bin/env bash
# Phase 2 module 2 acceptance checks (Wazuh connector, read-only).
# Run on VM2 after step 31 and step 30:  sudo deploy/verify/phase2-m2-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
py() { docker exec cs-wazuh python -c "$1"; }

echo "== Connector container"
chk "cs-wazuh running"                        sh -c "[ \"\$(docker inspect -f '{{.State.Running}}' cs-wazuh)\" = true ]"
chk "cs-wazuh runs as non-root"               sh -c "[ \"\$(docker exec cs-wazuh id -u)\" != 0 ]"
chk "cs-wazuh root filesystem read-only"      sh -c "[ \"\$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' cs-wazuh)\" = true ]"
chk "cs-wazuh publishes no port"              sh -c "[ -z \"\$(docker port cs-wazuh)\" ]"
chk "no Wazuh password in container settings" sh -c "! docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' cs-wazuh | grep -qi password="
chk "AppRole files present, secrets dir 700"  sh -c "[ -s $CS_SECRETS/wazuh_role_id ] && [ -s $CS_SECRETS/wazuh_secret_id ] && [ \$(stat -c %a $CS_SECRETS) = 700 ]"

echo "== OpenBao"
chk "AppRole reads the Wazuh secret"          py "
from cybersentinel.connectors.wazuh import _creds
c = _creds(); assert len(c['indexer_fingerprint']) == 64 and len(c['api_fingerprint']) == 64"
chk "AppRole cannot read other secrets"       py "
from cybersentinel.vault import read_kv, VaultError
try:
    read_kv('platform/postgres_admin')
except VaultError:
    pass
else:
    raise SystemExit(1)"

echo "== Wazuh data"
chk "connector pass succeeded (last 15 min)"  py "
from cybersentinel.connectors.wazuh import healthy
assert healthy()"
chk "Wazuh agents listed"                     py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from assets.endpoints where source='wazuh'\")).scalar_one() > 0"
chk "alert store readable"                    py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
_sessionmaker()().execute(text('select count(*) from events.alerts')).scalar_one()"
chk "wrong certificate refused (pinning)"     py "
from cybersentinel.config import get_settings
from cybersentinel.connectors.wazuh import PinnedClient, PinError
try:
    PinnedClient(get_settings().wazuh_indexer_url, '00' * 32).request('GET', '/', {})
except PinError:
    pass
else:
    raise SystemExit(1)"

echo "== Firewall (only the connector reaches Wazuh, and only Wazuh)"
chk "connector reaches Wazuh indexer"         sh -c "docker exec cs-wazuh python -c \"import socket; socket.create_connection(('$CS_WAZUH_IP', 9200), 5)\""
chk "connector cannot reach other Wazuh ports" sh -c "! docker exec cs-wazuh python -c \"import socket; socket.create_connection(('$CS_WAZUH_IP', 22), 5)\""
chk "connector has no internet"               sh -c "! docker exec cs-wazuh python -c \"import socket; socket.create_connection(('1.1.1.1', 443), 5)\""
chk "other edge containers cannot reach Wazuh" sh -c "! docker run --rm --network cs_edge --ip 172.31.10.99 curlimages/curl:8.10.1 -sk -m 6 -o /dev/null https://$CS_WAZUH_IP:9200/"

echo "== Alert noise"
chk "agent queue rules 202/203/204 suppressed" docker exec cs-api python -c "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from core.alert_suppressions where rule_id in ('202','203','204') and category='agent_health'\")).scalar_one() == 3"
chk "noise policy: 60602/61110 operational, 5108 host health" docker exec cs-api python -c "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
r = dict(_sessionmaker()().execute(text(\"select rule_id, category from core.alert_suppressions where created_by='system'\")).all())
assert r.get('60602') == r.get('61110') == 'operational' and r.get('5108') == 'agent_health'"

echo "== Monitoring"
chk "cs-wazuh in health metrics"              sh -c "/usr/local/sbin/cs-health-textfile && grep -q 'cs_container_present{name=\"cs-wazuh\"} 1' /var/lib/cybersentinel/textfile/cs_health.prom"

echo
docker exec cs-wazuh python -c "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
db = _sessionmaker()()
print('Agents:', dict(db.execute(text(\"select status, count(*) from assets.endpoints group by status\")).all()))
print('Alerts stored (24 h):', dict(db.execute(text(\"select severity, count(*) from events.alerts where ts > now() - interval '24 hours' group by severity\")).all()))
from datetime import UTC, datetime, timedelta
from cybersentinel import noise
print('Suppressed (24 h):', noise.suppressed_count(db, datetime.now(UTC) - timedelta(hours=24)))
" 2>/dev/null || true
echo "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
