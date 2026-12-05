#!/usr/bin/env bash
# cs-firewall-sync (root, every minute): apply the domain controller addresses set on the Integrations page
# (administrator + fresh MFA code, audited) to the firewall set that the AD collector may reach.
#
# Guardrails, checked again here whatever the console accepted: private IPv4 only (10/8, 172.16/12, 192.168/16),
# never this server's container networks (172.31/16), at most 4 addresses. Anything else stops the sync and leaves
# the firewall as it is. Only the nftables set inet cs_guard ad_dcs changes; the rules around it (collector address
# 172.31.10.21, TCP 389 and 636 only) are fixed by step 14. The applied list is reported back to the console.
set -uo pipefail
# shellcheck source=../lib/common.sh
source /opt/cybersentinel/src/deploy/lib/common.sh 2>/dev/null || source "$(dirname "$(readlink -f "$0")")/../lib/common.sh"
set +e
state=/etc/cybersentinel/ad-dcs.txt
log() { logger -t cs-firewall-sync "$*"; }

nft list set inet cs_guard ad_dcs >/dev/null 2>&1 || exit 0          # step 14 not run with module 7 yet
docker inspect -f '{{.State.Running}}' cs-api 2>/dev/null | grep -q true || exit 0
raw=$(timeout 60 docker exec cs-api python -m cybersentinel.egress ad-dcs) || { log "could not read the DC list"; exit 0; }
wanted=$(valid_dc_list <<<"$raw") || { log "refused: DC list has a non-private address or more than 4; firewall unchanged"; exit 1; }

current=$(nft -j list set inet cs_guard ad_dcs | python3 -c '
import json, sys
s = [x["set"] for x in json.load(sys.stdin)["nftables"] if "set" in x][0]
print("\n".join(sorted(e if isinstance(e, str) else str(e) for e in s.get("elem", []))))')
if [[ "$(sort <<<"$wanted" | sed '/^$/d')" != "$(sed '/^$/d' <<<"$current")" ]]; then
  elements=$(paste -sd, - <<<"$wanted")
  {
    echo "flush set inet cs_guard ad_dcs"
    [[ -n $elements ]] && echo "add element inet cs_guard ad_dcs { $elements }"
  } | nft -f - || { log "nft update failed; firewall unchanged"; exit 1; }
  log "AD collector may now reach: ${elements:-no domain controller} (TCP 389, 636)"
fi
printf '%s\n' "$wanted" > "$state.new" && mv "$state.new" "$state"     # used by step 14 and at boot
# shellcheck disable=SC2086  # one argument per address
timeout 60 docker exec cs-api python -m cybersentinel.egress ad-applied $wanted >/dev/null || log "could not report the applied list"
