#!/usr/bin/env bash
# Step 22: nightly backups (02:30 local time) and a first run now.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
install -d -m 0700 /data/backup/restic
install -d -m 0755 /var/lib/cybersentinel
install -m 0755 "$CS_REPO_DIR/deploy/systemd/cs-backup.sh" /usr/local/sbin/cs-backup
cat > /etc/systemd/system/cs-backup.service <<'UNIT'
[Unit]
Description=Cyber Sentinel nightly backup
After=docker.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/cs-backup
Nice=10
IOSchedulingClass=idle
UNIT
cat > /etc/systemd/system/cs-backup.timer <<'UNIT'
[Unit]
Description=Cyber Sentinel nightly backup at 02:30
[Timer]
OnCalendar=*-*-* 02:30:00
RandomizedDelaySec=10min
Persistent=true
[Install]
WantedBy=timers.target
UNIT
systemctl daemon-reload; systemctl enable --now cs-backup.timer >/dev/null
log "running the first backup now (a few minutes)"
systemctl start cs-backup.service
systemctl is-failed --quiet cs-backup.service && { journalctl -u cs-backup -n 40 --no-pager; die "backup failed"; }
RESTIC_PASSWORD_FILE=$CS_SECRETS/restic restic -r /data/backup/restic snapshots --latest 1
ok "backups scheduled daily at 02:30; first snapshot taken"
[[ ${CS_RESTIC_REPOSITORY:-NONE} == NONE ]] && warn "no offsite repository yet (CS_RESTIC_REPOSITORY=NONE): local copy only"
true
