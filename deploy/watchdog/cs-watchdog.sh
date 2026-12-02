#!/usr/bin/env bash
# Cyber Sentinel external watchdog. Runs on a Linux host OUTSIDE VM2 every minute (systemd timer or cron).
# Emails once when VM2 or its alerting pipeline has been unreachable for THRESHOLD minutes, and once on recovery.
# Needs only bash and curl. Configure the variables below or in /etc/cs-watchdog.env.
set -uo pipefail
[[ -f /etc/cs-watchdog.env ]] && source /etc/cs-watchdog.env
URL=${URL:-https://cybersentinel.tsh.ae}
THRESHOLD=${THRESHOLD:-10}                 # minutes
SMTP_URL=${SMTP_URL:-smtp://CHANGE_ME:25}  # e.g. smtp://mail.tsh.ae:25 (curl SMTP)
MAIL_FROM=${MAIL_FROM:-cs-watchdog@tsh.ae}
MAIL_TO=${MAIL_TO:-CHANGE_ME}
STATE=${STATE:-/var/lib/cs-watchdog}
mkdir -p "$STATE"

send() {
  printf 'From: %s\nTo: %s\nSubject: %s\nDate: %s\n\n%s\n' "$MAIL_FROM" "$MAIL_TO" "$1" "$(date -R)" "$2" |
    curl -sS --url "$SMTP_URL" --mail-from "$MAIL_FROM" --mail-rcpt "$MAIL_TO" --upload-file - || true
}

check() { # name path
  local name=$1 path=$2 fails_file="$STATE/$1.fails" alerted="$STATE/$1.alerted" fails
  if curl -fsS --max-time 10 "$URL$path" | grep -qi ok; then
    if [[ -f $alerted ]]; then send "[RECOVERED] Cyber Sentinel $name" "$URL$path is answering again at $(date -u)."; rm -f "$alerted"; fi
    echo 0 > "$fails_file"
  else
    fails=$(( $(cat "$fails_file" 2>/dev/null || echo 0) + 1 )); echo "$fails" > "$fails_file"
    if (( fails >= THRESHOLD )) && [[ ! -f $alerted ]]; then
      send "[DOWN] Cyber Sentinel $name" "$URL$path has failed for $fails consecutive minutes (since about $(date -u -d "-$fails min"))."
      touch "$alerted"
    fi
  fi
}
check platform /healthz
check alerting /healthz/alerting
