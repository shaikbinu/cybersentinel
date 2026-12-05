#!/usr/bin/env bash
# Phase 2 Integrations page acceptance checks (switches, credentials, tests, added services, egress approval).
# Run on VM2 after step 34 and step 30:  sudo deploy/verify/phase2-integrations-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
py() { docker exec cs-api python -c "$1"; }
url="https://$CS_FQDN"

echo "== OpenBao access for the console"
chk "database migrations at head"               sh -c "docker exec cs-api alembic current 2>/dev/null | grep -q '(head)'"
chk "API AppRole files present (step 34)"       sh -c "[ -s $CS_SECRETS/api_bao_role_id ] && [ -s $CS_SECRETS/api_bao_secret_id ]"
chk "API can log in to OpenBao and read Wazuh"  py "
from cybersentinel import vault
assert vault.read_kv('connectors/wazuh')"
chk "API cannot read outside kv/connectors"     py "
from cybersentinel import vault
try:
    vault.read_kv('platform/test-denied')
except vault.VaultError as e:
    assert '403' in str(e), e
else:
    raise SystemExit('read allowed')"

chk "intel worker AppRole files present"        sh -c "[ -s $CS_SECRETS/intel_bao_role_id ] && [ -s $CS_SECRETS/intel_bao_secret_id ]"
chk "intel worker cannot read Wazuh credentials" docker exec cs-intel python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/wazuh')
except vault.VaultError as e:
    assert '403' in str(e), e
else:
    raise SystemExit('read allowed')"

echo "== Egress approval"
chk "proxy has the integration allowlist"      sh -c "docker exec cs-squid grep -q integration_egress /etc/squid/squid.conf && [ -f $CS_CONFIG/squid/integration-egress.txt ]"
chk "approval list readable on the server"     docker exec cs-api python -m cybersentinel.egress list
chk "host helper timer active"                  systemctl is-active --quiet cs-egress-sync.timer
chk "host helper runs cleanly"                  /usr/local/sbin/cs-egress-sync
chk "console cannot write the allowlist"       sh -c "! docker exec cs-api test -e /etc/squid/integration-egress.txt"

echo "== Integrations"
chk "Wazuh credentials shown as set"            py "
from cybersentinel.db import _sessionmaker
from cybersentinel.models import Integration
r = _sessionmaker()().get(Integration, 'wazuh')
assert r is not None and r.secret_fields, 'not recorded yet'"
chk "catalogue lists Wazuh and the feeds"       py "
from cybersentinel import integrations as ig
assert {'wazuh', 'public_feeds', 'indicator_feeds', 'misp'} <= set(ig.BY_NAME)"
chk "Wazuh worker answers a connection test"    py "
import time
from datetime import UTC, datetime
from cybersentinel import integrations as ig
from cybersentinel.db import _sessionmaker
db = _sessionmaker()()
r = ig.row(db, 'wazuh'); asked = datetime.now(UTC); r.test_requested_at = asked; r.test_requested_by = 'checks'; db.commit()
for _ in range(36):
    time.sleep(5); db.expire_all()
    t = ig.row(db, 'wazuh').test_result
    if t and t.get('requested_at') and datetime.fromisoformat(t['requested_at']) >= asked:
        print(t['message']); assert t['ok'], t['message']; break
else:
    raise SystemExit('no answer from cs-wazuh')"
chk "feed worker answers a connection test"     py "
import time
from datetime import UTC, datetime
from cybersentinel import integrations as ig
from cybersentinel.db import _sessionmaker
db = _sessionmaker()()
r = ig.row(db, 'public_feeds'); asked = datetime.now(UTC); r.test_requested_at = asked; r.test_requested_by = 'checks'; db.commit()
for _ in range(36):
    time.sleep(5); db.expire_all()
    t = ig.row(db, 'public_feeds').test_result
    if t and t.get('requested_at') and datetime.fromisoformat(t['requested_at']) >= asked:
        assert t['ok'], t['message']; break
else:
    raise SystemExit('no answer from cs-intel')"

echo "== Console and API"
chk "Integrations API needs sign-in (401)"      sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/integrations) = 401 ]"
chk "Lookups API needs sign-in (401)"           sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/intel/lookups?value=8.8.8.8) = 401 ]"
chk "console has the Integrations page"         sh -c "grep -rqs 'Add integration' /opt/cybersentinel/console/assets"

echo
py "
from cybersentinel import integrations as ig
from cybersentinel.db import _sessionmaker
db = _sessionmaker()()
for n, k, r in ig.instances(db):
    print(f\"{(r.label if r and r.label else k.label)}: {'on' if ig.enabled(db, n) else 'off'}\")
" 2>/dev/null || true
echo "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
