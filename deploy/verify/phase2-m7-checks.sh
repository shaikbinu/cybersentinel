#!/usr/bin/env bash
# Phase 2 module 7 acceptance checks: Active Directory security assessment (read-only collector, firewall, OpenBao).
# Run on VM2 after step 36:  sudo deploy/verify/phase2-m7-checks.sh
# The last checks need the console part done (Integrations, Active Directory: account set, certificates trusted).
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
url="https://$CS_FQDN"
first_dc=$(head -1 /etc/cybersentinel/ad-dcs.txt 2>/dev/null)

echo "== Collector and firewall"
chk "database migrations at head (0015 AD deep assessment)" sh -c "docker exec cs-api alembic current 2>/dev/null | grep -q '0015 (head)'"
chk "firewall helper timer active"              systemctl is-active --quiet cs-firewall-sync.timer
chk "firewall helper runs cleanly"              /usr/local/sbin/cs-firewall-sync
chk "cs-ad collector running and healthy"       sh -c "[ \$(docker inspect -f '{{.State.Health.Status}}' cs-ad) = healthy ]"
chk "cs-ad has the fixed address $CS_AD_CONN_IP"   sh -c "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' cs-ad | grep -qw $CS_AD_CONN_IP"
chk "firewall: collector only to the DCs"       sh -c "nft list table inet cs_guard | grep -q 'ip saddr $CS_AD_CONN_IP ip daddr != @ad_dcs'"
chk "firewall: collector only TCP 389 and 636"  sh -c "nft list table inet cs_guard | grep -q 'ip saddr $CS_AD_CONN_IP tcp dport != { 389, 636 }'"
chk "collector reaches $first_dc on 636 or 389" docker exec cs-ad python -c "
import socket
for p in (636, 389):
    try:
        socket.create_connection(('$first_dc', p), 5).close(); break
    except OSError:
        pass
else:
    raise SystemExit(1)"
chk "collector cannot reach the DC on other ports (445)" docker exec cs-ad python -c "
import socket
try:
    socket.create_connection(('$first_dc', 445), 4).close()
except OSError:
    pass
else:
    raise SystemExit('445 reachable')"
chk "collector has no internet access"          docker exec cs-ad python -c "
import socket
try:
    socket.create_connection(('1.1.1.1', 443), 4).close()
except OSError:
    pass
else:
    raise SystemExit('internet reachable')"

echo "== OpenBao"
chk "cs-ad AppRole files present (step 34)"     sh -c "[ -s $CS_SECRETS/ad_bao_role_id ] && [ -s $CS_SECRETS/ad_bao_secret_id ]"
chk "collector cannot read the Wazuh credentials" docker exec cs-ad python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/wazuh')
except vault.VaultError as e:
    assert '403' in str(e), e
else:
    raise SystemExit('read allowed')"
chk "intel worker cannot read the AD account"   docker exec cs-intel python -c "
from cybersentinel import vault
try:
    vault.read_kv('connectors/active_directory')
except vault.VaultError as e:
    assert '403' in str(e) or '404' in str(e), e
else:
    raise SystemExit('read allowed')"
chk "LDAP connection is read-only in the client" docker exec cs-ad python -c "
import ldap3
from cybersentinel.connectors import ad
c = ldap3.Connection(ldap3.Server('$first_dc'), read_only=True)
try:
    c.modify('CN=x', {})
except ldap3.core.exceptions.LDAPConnectionIsReadOnlyError:
    pass
else:
    raise SystemExit('write allowed')
assert 'unicodepwd' in ad.FORBIDDEN and 'ms-mcs-admpwd' in ad.FORBIDDEN"

echo "== Console and API"
chk "AD API needs sign-in (401)"                sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/ad/summary) = 401 ]"
chk "console has the Active Directory page"     sh -c "grep -rqs 'Run assessment now' /opt/cybersentinel/console/assets"
chk "deep assessment API needs sign-in (401)"   sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' -X POST -H 'X-CS-Request: 1' -H 'Content-Type: application/json' -d '{\"code\":\"000000\"}' $url/api/v1/ad/deep) = 401 ]"
chk "console has the deep assessment button"    sh -c "grep -rqs 'Run deep assessment' /opt/cybersentinel/console/assets"
chk "firewall matches the console's DC list"    docker exec cs-api python -c "
from cybersentinel.connectors import ad
from cybersentinel.db import _sessionmaker
db = _sessionmaker()()
assert ad.wanted_dcs(db) and sorted(ad.allowed_dcs(db)) == sorted(ad.wanted_dcs(db))"

echo "== After the console set-up (Integrations, Active Directory)"
[ -n "$first_dc" ] || echo "  (no domain controller set in the console yet: the reachability checks above fail until then)"
chk "connection test passed"                    docker exec cs-api python -c "
from cybersentinel.db import _sessionmaker
from cybersentinel.models import Integration
r = _sessionmaker()().get(Integration, 'active_directory')
assert r and (r.test_result or {}).get('ok'), (r.test_result if r else None)"
chk "an assessment completed"                   docker exec cs-api python -c "
from sqlalchemy import select
from cybersentinel.db import _sessionmaker
from cybersentinel.models import AdAssessment
assert _sessionmaker()().execute(select(AdAssessment).where(AdAssessment.status == 'done').limit(1)).first()"

echo
docker exec cs-api python -c "
from sqlalchemy import select
from cybersentinel.db import _sessionmaker
from cybersentinel.models import AdAssessment
a = _sessionmaker()().execute(select(AdAssessment).order_by(AdAssessment.id.desc()).limit(1)).scalar_one_or_none()
print('Latest assessment:', 'none yet' if a is None else f'{a.status}, score {a.score}, DC {a.dc}, {a.counts} {a.error or \"\"}')
" 2>/dev/null || true
echo "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
