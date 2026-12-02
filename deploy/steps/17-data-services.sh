#!/usr/bin/env bash
# Step 17: start the data zone (OpenBao, PostgreSQL, OpenSearch, NATS, Valkey).
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
set -a; source "$CS_REPO_DIR/deploy/images.env"; set +a
cd "$CS_REPO_DIR/deploy/compose" || exit 1

log "pulling and building images"
compose -f data.yml pull --ignore-buildable
compose -f data.yml build --pull

# Data directories owned by the user each image runs as
mk() { install -d -m 0750 "$1"; chown "$2:$2" "$1"; }
mk "$CS_DATA/postgres"   "$(image_uid cybersentinel/postgres:local postgres)"
mk "$CS_DATA/opensearch" "$(image_uid "$IMG_OPENSEARCH" opensearch)"
mk "$CS_DATA/valkey"     "$(image_uid "$IMG_VALKEY" valkey)"
mk "$CS_DATA/openbao"    "$(image_uid "$IMG_OPENBAO" openbao)"
mk "$CS_DATA/nats"       0
mk "$CS_BACKUP/pgbackrest" "$(image_uid cybersentinel/postgres:local postgres)"

compose -f data.yml up -d
for c in cs-openbao cs-postgres cs-opensearch cs-nats cs-valkey; do wait_healthy "$c" 60; done

# pgBackRest stanza (idempotent) and a first full backup
docker exec -u postgres cs-postgres pgbackrest --stanza=cs stanza-create
docker exec -u postgres cs-postgres pgbackrest --stanza=cs check
docker exec -u postgres cs-postgres pgbackrest --stanza=cs --type=full backup
ok "pgBackRest stanza created and first full backup taken"

# Confirm the application database and pgvector exist
docker exec -u postgres cs-postgres psql -d cybersentinel -tAc "select extname from pg_extension where extname='vector'" | grep -q vector \
  && ok "database cybersentinel with pgvector ready" || die "database cybersentinel or pgvector missing"
ok "data zone running"
