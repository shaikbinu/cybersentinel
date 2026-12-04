#!/usr/bin/env bash
# Phase 2 module 3 acceptance checks (incidents).
# Run on VM2 after step 30:  sudo deploy/verify/phase2-m3-checks.sh
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
pass=0; fail=0
chk() { local d=$1; shift; if "$@" >/dev/null 2>&1; then printf '  PASS  %s\n' "$d"; pass=$((pass + 1)); else printf '  FAIL  %s\n' "$d"; fail=$((fail + 1)); fi; }
py() { docker exec cs-api python -c "$1"; }
url="https://$CS_FQDN"

echo "== Database"
chk "database migrations at head"             sh -c "docker exec cs-api alembic current 2>/dev/null | grep -q '(head)'"
chk "incident tables present"                 py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
assert _sessionmaker()().execute(text(\"select count(*) from information_schema.tables where table_schema='events' and table_name in ('incidents','incident_alerts','incident_notes')\")).scalar_one() == 3"

echo "== Incident engine"
chk "incident run succeeds"                   docker exec cs-api python -m cybersentinel.cli incidents
chk "policy: level 12 opens incidents"        py "
from cybersentinel.config import get_settings
assert get_settings().incident_min_level == 12"
chk "no incident holds a suppressed alert"    py "
from sqlalchemy import select, func
from cybersentinel import noise
from cybersentinel.db import _sessionmaker
from cybersentinel.models import Alert, IncidentAlert
db = _sessionmaker()()
assert db.execute(select(func.count()).select_from(IncidentAlert).join(Alert, Alert.id == IncidentAlert.alert_id).where(noise.suppressed())).scalar_one() == 0"
chk "cs-wazuh still healthy"                  sh -c "[ \"\$(docker inspect -f '{{.State.Health.Status}}' cs-wazuh)\" = healthy ]"

echo "== API through NGINX"
chk "incidents need sign-in (401)"            sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/api/v1/incidents) = 401 ]"
chk "incidents page served"                   sh -c "[ \$(curl -s -o /dev/null -w '%{http_code}' --resolve '$CS_FQDN:443:$CS_HOST_IP' $url/incidents) = 200 ]"

echo
py "
from sqlalchemy import text
from cybersentinel.db import _sessionmaker
db = _sessionmaker()()
print('Incidents by status:', dict(db.execute(text('select status, count(*) from events.incidents group by status')).all()))
print('Open by rule:', dict(db.execute(text(\"select rule, count(*) from events.incidents where status in ('new','acknowledged','investigating') group by rule\")).all()))
" 2>/dev/null || true
echo "Result: $pass passed, $fail failed"
[[ $fail -eq 0 ]]
