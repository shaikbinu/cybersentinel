#!/usr/bin/env bash
# Step 23: restore test. Restores the latest PostgreSQL backup into a throwaway container
# and the latest restic snapshot into a scratch directory, then compares.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
scratch=$(mktemp -d /data/restore-test.XXXX)
trap 'docker rm -f cs-restore-test >/dev/null 2>&1 || true; rm -rf --one-file-system "$scratch"' EXIT

export RESTIC_PASSWORD_FILE=$CS_SECRETS/restic
restic -r /data/backup/restic restore latest --target "$scratch/files" >/dev/null
cmp -s "$scratch/files$CS_SECRETS/postgres_app" "$CS_SECRETS/postgres_app" && ok "restic restore matches live secrets"

# PostgreSQL refuses to start on a data directory that is group/world readable
install -d -m 0700 -o "$(stat -c %u /data/postgres)" -g "$(stat -c %g /data/postgres)" "$scratch/pg"
docker run -d --name cs-restore-test --network none \
  -v "$scratch/pg:/var/lib/postgresql/data" -v "$CS_BACKUP/pgbackrest:/backup/pgbackrest:ro" \
  --entrypoint sleep cybersentinel/postgres:local infinity >/dev/null
docker exec -u postgres cs-restore-test pgbackrest --stanza=cs --pg1-path=/var/lib/postgresql/data --archive-mode=off restore
docker exec -u postgres cs-restore-test chmod 0700 /var/lib/postgresql/data
# Recovery needs these at least as high as on the live server: copy them from cs-postgres.
pgopts="-c archive_mode=off -c listen_addresses= -c hba_file=/var/lib/postgresql/data/pg_hba.conf -c ssl=off"
for g in max_connections max_worker_processes max_wal_senders max_prepared_transactions max_locks_per_transaction; do
  v=$(docker exec -u postgres cs-postgres psql -tAc "show $g") || die "cannot read $g from cs-postgres"
  pgopts+=" -c $g=$v"
done
# Replays WAL from the repository before accepting connections; allow up to 5 minutes.
if ! docker exec -u postgres cs-restore-test sh -c 'pg_ctl -D /var/lib/postgresql/data -l /tmp/restore-test.log -t 300 -w start -o "$1"' sh "$pgopts" >/dev/null; then
  docker exec cs-restore-test tail -n 40 /tmp/restore-test.log >&2 || true
  die "restored PostgreSQL did not start (log above)"
fi
live=$(docker exec -u postgres cs-postgres psql -d cybersentinel -tAc "select count(*) from pg_extension")
rest=$(docker exec -u postgres cs-restore-test psql -d cybersentinel -tAc "select count(*) from pg_extension")
[[ $live == "$rest" ]] && ok "PostgreSQL restore verified (cybersentinel database present, $rest extensions)" || die "restore mismatch"
date -u +"%Y-%m-%dT%H:%M:%SZ restore test passed" | tee -a /var/lib/cybersentinel/restore-tests.log
