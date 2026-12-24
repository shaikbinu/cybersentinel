#!/usr/bin/env bash
# cs-firewall-sync (root, every minute): apply the addresses set on the Integrations page (administrator + fresh MFA
# code, audited) to the firewall sets of the connectors that reach devices on the LAN: the AD collector (domain
# controllers, set ad_dcs) and, from module 8, the FortiGate and Clear NDR connectors (address and port pairs, sets
# fgt_targets and ndr_targets; TCP only, rules fixed by step 14).
#
# Guardrails, checked again here whatever the console accepted: private IPv4 only (10/8, 172.16/12, 192.168/16),
# never this server's container networks (172.31/16), at most 4 addresses per client and 16 in all. Anything else stops the sync and leaves
# the firewall as it is. Only the nftables set inet cs_guard ad_dcs changes; the rules around it (collector address
# 172.31.10.21, TCP 389 and 636 only) are fixed by step 14. The applied list is reported back to the console.
set -uo pipefail
# shellcheck source=../lib/common.sh
source /opt/cybersentinel/src/deploy/lib/common.sh 2>/dev/null || source "$(dirname "$(readlink -f "$0")")/../lib/common.sh"
set +e
trap - ERR
state=/etc/cybersentinel/ad-dcs.txt
log() { logger -t cs-firewall-sync "$*"; }

docker inspect -f '{{.State.Running}}' cs-api 2>/dev/null | grep -q true || exit 0

# FortiGate and Clear NDR (module 8): "IP PORT" from the console -> "IP . PORT" set elements
lan_sync() { # set-name connector max label
  local set=$1 name=$2 max=$3 label=$4 raw wanted current elements file=/etc/cybersentinel/$1.txt
  nft list set inet cs_guard "$set" >/dev/null 2>&1 || return 0      # step 14 not run with module 8 yet
  raw=$(timeout 60 docker exec cs-api python -m cybersentinel.egress lan-targets "$name") || { log "could not read the $label address"; return 0; }
  wanted=$(valid_target_list "$max" <<<"$raw") || { log "refused: $label address not private or too many; firewall unchanged"; return 1; }
  current=$(nft -j list set inet cs_guard "$set" | python3 -c '
import json, sys
s = [x["set"] for x in json.load(sys.stdin)["nftables"] if "set" in x][0]
out = []
for e in s.get("elem", []):
    c = e.get("concat") if isinstance(e, dict) else None
    if c:
        out.append(f"{c[0]} . {c[1]}")
print("\n".join(sorted(out)))')
  if [[ "$(sort <<<"$wanted" | sed '/^$/d')" != "$(sed '/^$/d' <<<"$current")" ]]; then
    elements=$(paste -sd, - <<<"$wanted")
    {
      echo "flush set inet cs_guard $set"
      if [[ -n $elements ]]; then echo "add element inet cs_guard $set { $elements }"; fi
    } | nft -f - || { log "nft update failed for $set; firewall unchanged"; return 1; }
    log "$label connector may now reach: ${elements:-nothing} (TCP)"
  fi
  printf '%s\n' "$wanted" > "$file.new" && mv "$file.new" "$file"
  # shellcheck disable=SC2046  # one argument per pair
  timeout 60 docker exec cs-api python -m cybersentinel.egress lan-applied "$name" $(sed 's/ \. /:/' <<<"$wanted") >/dev/null \
    || log "could not report the applied $label list"
}
lan_sync fgt_targets fortigate 2 FortiGate
lan_sync ndr_targets clear_ndr 1 "Clear NDR"
lan_sync pan_targets paloalto 2 "Palo Alto"
lan_sync veeam_targets veeam 1 "Veeam"

# Wazuh servers of clients that have their own (set wazuh_ips; TCP 9200 and 55000 only, rules fixed by step 14).
# The Wazuh fixed at deployment (wazuh-base.txt, written by step 14) always stays in the set.
wazuh_sync() {
  local base raw extra wanted current elements file=/etc/cybersentinel/wazuh-ips.txt
  nft list set inet cs_guard wazuh_ips >/dev/null 2>&1 || return 0   # step 14 not run with this set yet
  [[ -s /etc/cybersentinel/wazuh-base.txt ]] || return 0
  base=$(valid_dc_list < /etc/cybersentinel/wazuh-base.txt) || { log "wazuh-base.txt invalid; firewall unchanged"; return 1; }
  [[ -n $base ]] || return 0
  raw=$(timeout 60 docker exec cs-api python -m cybersentinel.egress wazuh-ips) || { log "could not read the Wazuh addresses"; return 0; }
  extra=$(valid_dc_list <<<"$raw") || { log "refused: a Wazuh address is not private or there are more than 4; firewall unchanged"; return 1; }
  wanted=$(printf '%s\n%s\n' "$base" "$extra" | sed '/^$/d' | LC_ALL=C sort -u)
  current=$(nft -j list set inet cs_guard wazuh_ips | python3 -c '
import json, sys
s = [x["set"] for x in json.load(sys.stdin)["nftables"] if "set" in x][0]
print("\n".join(sorted(e if isinstance(e, str) else str(e) for e in s.get("elem", []))))')
  if [[ "$wanted" != "$(sed '/^$/d' <<<"$current")" ]]; then
    elements=$(paste -sd, - <<<"$wanted")
    printf 'flush set inet cs_guard wazuh_ips\nadd element inet cs_guard wazuh_ips { %s }\n' "$elements" | nft -f - \
      || { log "nft update failed for wazuh_ips; firewall unchanged"; return 1; }
    log "Wazuh connector may now reach: $elements (TCP 9200, 55000)"
  fi
  printf '%s\n' "$extra" > "$file.new" && mv "$file.new" "$file"
  # shellcheck disable=SC2086  # one argument per address
  timeout 60 docker exec cs-api python -m cybersentinel.egress wazuh-applied $wanted >/dev/null \
    || log "could not report the applied Wazuh list"
}
wazuh_sync

nft list set inet cs_guard ad_dcs >/dev/null 2>&1 || exit 0          # step 14 not run with module 7 yet
raw=$(timeout 60 docker exec cs-api python -m cybersentinel.egress ad-dcs) || { log "could not read the DC list"; exit 0; }
wanted=$(valid_dc_list 16 <<<"$raw") || { log "refused: DC list has a non-private address or more than 16; firewall unchanged"; exit 1; }

current=$(nft -j list set inet cs_guard ad_dcs | python3 -c '
import json, sys
s = [x["set"] for x in json.load(sys.stdin)["nftables"] if "set" in x][0]
print("\n".join(sorted(e if isinstance(e, str) else str(e) for e in s.get("elem", []))))')
if [[ "$(sort <<<"$wanted" | sed '/^$/d')" != "$(sed '/^$/d' <<<"$current")" ]]; then
  elements=$(paste -sd, - <<<"$wanted")
  {
    echo "flush set inet cs_guard ad_dcs"
    if [[ -n $elements ]]; then echo "add element inet cs_guard ad_dcs { $elements }"; fi
  } | nft -f - || { log "nft update failed; firewall unchanged"; exit 1; }
  log "AD collector may now reach: ${elements:-no domain controller} (TCP 389, 636)"
fi
printf '%s\n' "$wanted" > "$state.new" && mv "$state.new" "$state"     # used by step 14 and at boot
# shellcheck disable=SC2086  # one argument per address
timeout 60 docker exec cs-api python -m cybersentinel.egress ad-applied $wanted >/dev/null || log "could not report the applied list"
