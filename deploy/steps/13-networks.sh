#!/usr/bin/env bash
# Step 13: create the Docker zone networks with fixed subnets.
source "$(dirname "$0")/../lib/common.sh"
require_root

mknet() { # name subnet gateway internal(yes/no)
  local name=$1 subnet=$2 gw=$3 internal=$4 args=()
  if docker network inspect "$name" >/dev/null 2>&1; then ok "network $name exists"; return; fi
  [[ $internal == yes ]] && args+=(--internal)
  docker network create --driver bridge --subnet "$subnet" --gateway "$gw" \
    -o com.docker.network.bridge.name="${name//_/-}" -o com.docker.network.bridge.enable_icc=true \
    "${args[@]}" "$name" >/dev/null
  ok "network $name ($subnet, internal=$internal)"
}

mknet cs_edge     "$CS_NET_EDGE"     172.31.10.1 no
mknet cs_app      "$CS_NET_APP"      172.31.20.1 yes
mknet cs_data     "$CS_NET_DATA"     172.31.30.1 yes
mknet cs_ai       "$CS_NET_AI"       "$CS_AI_BRIDGE_IP" yes
mknet cs_ai_stage "$CS_NET_AI_STAGE" 172.31.41.1 yes
mknet cs_mgmt     "$CS_NET_MGMT"     "$CS_MGMT_BRIDGE_IP" yes

for b in cs-ai:$CS_AI_BRIDGE_IP cs-mgmt:$CS_MGMT_BRIDGE_IP; do
  ip -br addr show "${b%%:*}" | grep -q "${b#*:}" && ok "bridge ${b%%:*} has ${b#*:}" \
    || die "bridge ${b%%:*} has no address ${b#*:}; host services cannot bind to it"
done
