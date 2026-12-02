#!/usr/bin/env bash
# Nightly backup: PostgreSQL full backup with pgBackRest, then restic snapshot of backups,
# configuration, secrets, internal PKI and OpenBao data to a local repository on /data
# and (if configured) to the offsite repository.
set -Eeuo pipefail
source /etc/cybersentinel/site.env
state=/var/lib/cybersentinel
export RESTIC_PASSWORD_FILE=/opt/cybersentinel/secrets/restic

docker exec -u postgres cs-postgres pgbackrest --stanza=cs --type=full backup
date +%s > "$state/backup-postgres.last"

paths=(/opt/cybersentinel/backup /opt/cybersentinel/config /opt/cybersentinel/secrets /opt/cybersentinel/pki
       /opt/cybersentinel/certs /etc/cybersentinel /data/openbao)
run_restic() {
  local repo=$1
  export RESTIC_REPOSITORY=$repo
  restic cat config >/dev/null 2>&1 || restic init
  restic backup --tag nightly --one-file-system "${paths[@]}"
  restic forget --tag nightly --keep-daily 14 --keep-weekly 8 --keep-monthly 6 --prune
  restic check --read-data-subset=5%
}
run_restic /data/backup/restic
if [[ ${CS_RESTIC_REPOSITORY:-NONE} != NONE && $CS_RESTIC_REPOSITORY != *CHANGE_ME* ]]; then
  run_restic "$CS_RESTIC_REPOSITORY"
fi
date +%s > "$state/backup-restic.last"
