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

# MISP (module 4, step 32): a consistent dump of its MariaDB (not the live data files) plus its configuration,
# uploaded files and GnuPG keys.
if [[ $(docker inspect -f '{{.State.Running}}' cs-misp-db 2>/dev/null) == true ]]; then
  install -d -m 0700 /data/cybersentinel/misp-backup
  docker exec cs-misp-db sh -c 'exec mariadb-dump -uroot -p"$MARIADB_ROOT_PASSWORD" --single-transaction --quick --routines --events misp' \
    | gzip > /data/cybersentinel/misp-backup/misp.sql.gz.tmp
  mv /data/cybersentinel/misp-backup/misp.sql.gz.tmp /data/cybersentinel/misp-backup/misp.sql.gz
  date +%s > "$state/backup-misp.last"
  paths+=(/data/cybersentinel/misp-backup /data/cybersentinel/misp/configs /data/cybersentinel/misp/files
          /data/cybersentinel/misp/gnupg)
fi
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
