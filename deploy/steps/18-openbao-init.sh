#!/usr/bin/env bash
# Step 18: initialise OpenBao ONCE, with key custodians present, then unseal.
#   init:    sudo deploy/steps/18-openbao-init.sh init
#   unseal:  sudo deploy/steps/18-openbao-init.sh unseal   (after every OpenBao restart; 3 custodians)
#   status:  sudo deploy/steps/18-openbao-init.sh status
source "$(dirname "$0")/../lib/common.sh"
require_root
bao() { docker exec -it cs-openbao bao "$@"; }

case ${1:-status} in
  init)
    if docker exec cs-openbao bao status -format=json 2>/dev/null | jq -e '.initialized' >/dev/null; then
      die "OpenBao is already initialised"
    fi
    cat <<'TXT'
OpenBao will print 5 unseal key shares and 1 initial root token ON SCREEN ONLY.
 - Each of the 5 custodians records ONE share (password manager or sealed envelope).
 - Nothing is written to disk on this server. If the shares are lost, the vault cannot be opened.
 - The root token is used once in the next minutes and then revoked.
Press Enter when the custodians are ready, or Ctrl-C to stop.
TXT
    read -r _
    bao operator init -key-shares=5 -key-threshold=3
    ;;
  unseal)
    log "Each of 3 custodians enters their share when prompted"
    for _ in 1 2 3; do bao operator unseal; done
    ;;
  status) bao status || true ;;
  *) die "usage: $0 init|unseal|status" ;;
esac
