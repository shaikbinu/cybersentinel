#!/usr/bin/env bash
# cs-egress-sync (root, every minute): copy internet destinations approved on the Integrations page into the egress
# proxy allowlist for the intel worker, and reload the proxy when the list changed.
#
# Guardrails: only lines that are plain public host names are accepted, at most 25; anything else stops the sync and
# leaves the current list in place. The list is used by one Squid rule only (source 172.31.20.30, the intel worker).
set -uo pipefail
list=/opt/cybersentinel/config/squid/integration-egress.txt
max=25
host_re='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'
log() { logger -t cs-egress-sync "$*"; }

[[ -f $list ]] || exit 0
docker inspect -f '{{.State.Running}}' cs-api 2>/dev/null | grep -q true || exit 0
hosts=$(timeout 60 docker exec cs-api python -m cybersentinel.egress approved) || { log "could not read approvals"; exit 0; }
count=0
while IFS= read -r h; do
  [[ -z $h ]] && continue
  [[ ${#h} -le 253 && $h =~ $host_re ]] || { log "refused: invalid host name in approvals; list unchanged"; exit 1; }
  count=$((count + 1))
done <<<"$hosts"
[[ $count -le $max ]] || { log "refused: $count hosts is over the limit of $max; list unchanged"; exit 1; }

new=$(printf '# Approved on the Integrations page or with deploy/steps/35-egress.sh; one host per line\n%s\n' "$hosts")
[[ "$new" == "$(cat "$list")" ]] && exit 0
printf '%s\n' "$new" > "$list"      # same inode: the proxy's read-only bind mount sees the change
if docker exec cs-squid squid -k reconfigure; then
  log "egress allowlist updated: $count host(s): $(tr '\n' ' ' <<<"$hosts")"
else
  log "egress allowlist written but the proxy did not reload"
fi
