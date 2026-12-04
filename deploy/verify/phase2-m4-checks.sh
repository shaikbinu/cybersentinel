#!/usr/bin/env bash
# Phase 2 module 4 acceptance checks (threat intelligence: indicator feeds, MISP).
# Run on VM2 after step 30 and step 32:  sudo deploy/verify/phase2-m4-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
py() { docker exec cs-api python -c "$1"; }
url="https://$CS_FQDN"

echo "== Indicator feeds (through Squid)"
chk "database migrations at head"             sh -c "docker exec cs-api alembic current 2>/dev/null | grep -q '(head)'"
for src in feodo spamhaus_drop; do
  chk "$src fetched in the last 3 hours"      py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select items_total from intel.feed_status where source='$src' and last_success > now() - interval '3 hours'\")).scalar_one() > 0"
done
chk "no internal address listed as malicious" py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from intel.indicators where kind in ('ip','cidr') and (value::inet <<= '10.0.0.0/8' or value::inet <<= '172.16.0.0/12' or value::inet <<= '192.168.0.0/16')\")).scalar_one() == 0"
chk "feed hosts refused to other app containers" sh -c "docker run --rm --network cs_app curlimages/curl:8.10.1 -s -o /dev/null -w '%{http_code} %{http_connect}' -x http://172.31.20.10:3128 https://feodotracker.abuse.ch/ 2>/dev/null | grep -q 403"

echo "== MISP"
for c in cs-misp-db cs-misp-redis cs-misp-modules cs-misp-core cs-misp-web; do
  chk "$c healthy"                            sh -c "[ \"\$(docker inspect -f '{{.State.Health.Status}}' $c)\" = healthy ]"
done
chk "MISP database not reachable from cs_app" sh -c "! docker run --rm --network cs_app curlimages/curl:8.10.1 -s -m 5 telnet://misp-db:3306"
chk "MISP API answers the platform's key"     docker exec cs-intel python -c "
import urllib.request
k = open('/run/secrets/misp_api_key').read().strip()
r = urllib.request.Request('http://misp-web:8080/servers/getVersion', headers={'Authorization': k, 'Accept': 'application/json'})
assert b'version' in urllib.request.build_opener(urllib.request.ProxyHandler({})).open(r, timeout=20).read()"
chk "MISP web on 8443 through NGINX"          sh -c "curl -s --resolve '$CS_FQDN:8443:$CS_HOST_IP' -o /dev/null -w '%{http_code}' $url:8443/users/login | grep -qE '^(200|302)$'"
chk "MISP may fetch only CIRCL via Squid"     sh -c "docker exec cs-misp-core curl -s -o /dev/null -w '%{http_code} %{http_connect}' -x http://172.31.20.10:3128 https://www.cisa.gov/ | grep -q 403"
chk "MISP indicators pulled by cs-intel"      py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from intel.feed_status where source='misp' and last_success is not null\")).scalar_one() == 1"

echo "== Console"
chk "intel API needs sign-in (401)"           sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/intel/summary) = 401 ]"

echo
py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
db = _sessionmaker()()
print('Indicators:', dict(db.execute(text('select source, count(*) from intel.indicators group by source')).all()))
print('Open known-bad-IP incidents:', db.execute(text(\"select count(*) from events.incidents where rule='known_bad_ip' and status in ('new','acknowledged','investigating')\")).scalar_one())
" 2>/dev/null || true
echo "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
