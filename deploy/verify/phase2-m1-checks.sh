#!/usr/bin/env bash
# Phase 2 module 1 acceptance checks (core API, sign-in, RBAC, audit log, console).
# Run on VM2:  sudo deploy/verify/phase2-m1-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
url="https://$CS_FQDN"
py() { docker exec cs-api python -c "$1"; }

echo "== API container"
chk "cs-api healthy"                          sh -c "[ \"\$(docker inspect -f '{{.State.Health.Status}}' cs-api)\" = healthy ]"
chk "cs-api runs as non-root"                 sh -c "[ \"\$(docker exec cs-api id -u)\" != 0 ]"
chk "cs-api root filesystem read-only"        sh -c "[ \"\$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' cs-api)\" = true ]"
chk "cs-api publishes no port"                sh -c "[ -z \"\$(docker port cs-api)\" ]"
chk "API secret key root-only on host"        sh -c "[ -s $CS_SECRETS/api_secret_key ] && [ \$(stat -c %a $CS_SECRETS) = 700 ]"
chk "database migrations at head"             sh -c "docker exec cs-api alembic current 2>/dev/null | grep -q '(head)'"
chk "API uses TLS to PostgreSQL"              py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text('select ssl from pg_stat_ssl where pid = pg_backend_pid()')).scalar_one()"
chk "7 roles synced to the database"          py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text('select count(*) from core.roles')).scalar_one() == 7"

echo "== Through NGINX"
chk "console served"                          sh -c "curl -sS --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/ | grep -q 'id=\"root\"'"
chk "deep links fall back to the console"     sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/admin/users) = 200 ]"
chk "API health public"                       sh -c "curl -sS --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/health | grep -q '\"status\":\"ok\"'"
chk "protected route needs sign-in (401)"     sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/admin/users) = 401 ]"
chk "write without CSRF header refused (403)" sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' -H 'Content-Type: application/json' -d '{}' $url/api/v1/auth/login) = 403 ]"
chk "wrong password refused (401)"            sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' -H 'Content-Type: application/json' -H 'X-CS-Request: 1' -d '{\"username\":\"cs-check-nobody\",\"password\":\"x\"}' $url/api/v1/auth/login) = 401 ]"
chk "errors are problem+json"                 sh -c "curl -sS -D - -o /dev/null --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/admin/users | grep -qi 'content-type: application/problem+json'"
chk "API responses not cached"                sh -c "curl -sS -D - -o /dev/null --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/health | grep -qi 'cache-control: no-store'"
chk "console has CSP and HSTS"                sh -c "h=\$(curl -sS -D - -o /dev/null --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/); echo \"\$h\" | grep -qi content-security-policy && echo \"\$h\" | grep -qi strict-transport-security"
chk "API port not reachable from the LAN"     sh -c "! curl -s --max-time 3 http://$CS_HOST_IP:8000/api/v1/health"
chk "no hosting/dev company name in console"  sh -c "! grep -rqiE 'asp[g]ulf' $CS_ROOT/console"

echo "== Audit log"
chk "failed sign-in recorded in audit log"    py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from audit.audit_log where action='auth.login' and outcome='failure' and actor='cs-check-nobody'\")).scalar_one() > 0"
chk "audit log refuses UPDATE"                py "
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError
from cybersentinel.db import _sessionmaker
s = _sessionmaker()()
try:
    s.execute(text('update audit.audit_log set actor = actor'))
except DBAPIError:
    raise SystemExit(0)
raise SystemExit(1)"
chk "audit hash chain intact"                 py "
from cybersentinel import audit
from cybersentinel.db import _sessionmaker
assert audit.verify_chain(_sessionmaker()())['ok']"
chk "at least one Platform Administrator"     py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from core.user_roles where role_code='platform_admin'\")).scalar_one() > 0"

echo "== Threat feeds (egress through the proxy)"
chk "cs-intel running"                        sh -c "[ \"\$(docker inspect -f '{{.State.Running}}' cs-intel)\" = true ]"
chk "CISA KEV fetched"                        py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select items_total from intel.feed_status where source='cisa_kev' and last_success > now() - interval '3 hours'\")).scalar_one() > 0"
chk "NVD fetched"                             py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from intel.feed_status where source='nvd' and last_success > now() - interval '3 hours'\")).scalar_one() == 1"
chk "feed hosts refused to other app containers" sh -c "docker run --rm --network cs_app curlimages/curl:8.10.1 -s -o /dev/null -w '%{http_code} %{http_connect}' -x http://172.31.20.10:3128 https://www.cisa.gov/ 2>/dev/null | grep -q 403"
chk "intel container has no direct internet"  sh -c "! docker exec cs-intel python -c \"import urllib.request; urllib.request.urlopen('https://www.cisa.gov/', timeout=5)\""

echo "== Monitoring"
chk "cs-api in health metrics"                sh -c "/usr/local/sbin/cs-health-textfile && grep -q 'cs_container_healthy{name=\"cs-api\"} 1' /var/lib/cybersentinel/textfile/cs_health.prom"
chk "cs-intel in health metrics"              sh -c "grep -q 'cs_container_present{name=\"cs-intel\"} 1' /var/lib/cybersentinel/textfile/cs_health.prom"

echo
echo "Result: $pass passed, $fail failed"
(( fail == 0 ))
