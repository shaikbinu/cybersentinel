#!/usr/bin/env bash
# Step 18c: recover OpenBao administrator access when an administrator password is forgotten.
# Needs 3 of the 5 unseal key custodians. A one-time root token is generated (OpenBao "generate-root",
# protected by a one-time password that never leaves this shell), used to set a new password for the
# administrator account (or create a new one), and revoked immediately. Every action is in the OpenBao audit log.
# Usage: sudo deploy/steps/18c-openbao-reset-admin.sh
source "$(dirname "$0")/../lib/common.sh"
require_root
bx() { docker exec -i cs-openbao bao "$@"; }          # reads stdin
bn() { docker exec cs-openbao bao "$@" </dev/null; }  # never touches the terminal input

docker exec cs-openbao bao status -format=json 2>/dev/null | jq -e '.sealed == false' >/dev/null \
  || die "OpenBao is sealed or not running: unseal it first (step 18 unseal)"

read -rp "Administrator account to reset or create [tshadmin]: " ADMIN; ADMIN=${ADMIN:-tshadmin}
[[ $ADMIN =~ ^[A-Za-z0-9._-]{3,64}$ ]] || die "account name may use letters, digits, dot, dash and underscore"
read -rsp "New password for $ADMIN (min 16 chars): " PW; echo
read -rsp "Repeat the new password: " PW2; echo
[[ $PW == "$PW2" ]] || die "passwords do not match"
(( ${#PW} >= 16 )) || die "password too short"
unset PW2

ROOT=""
cleanup() {
  if [[ -n $ROOT ]]; then
    docker exec -e BAO_TOKEN="$ROOT" cs-openbao bao token revoke -self </dev/null >/dev/null 2>&1 \
      && ok "one-time root token revoked" || warn "could not revoke the root token; revoke it now"
  fi
  bn operator generate-root -cancel >/dev/null 2>&1 || true
}
trap cleanup EXIT

bn operator generate-root -cancel >/dev/null 2>&1 || true   # clear an earlier, unfinished attempt
init=$(bn operator generate-root -init -format=json) || die "could not start root token generation"
NONCE=$(jq -r .nonce <<< "$init"); OTP=$(jq -r .otp <<< "$init")
log "Each of 3 custodians enters their unseal key share (hidden input)"
ENCODED=""
for i in 1 2 3; do
  read -rsp "Custodian $i, unseal key share: " SHARE; echo
  out=$(printf '%s' "$SHARE" | bx operator generate-root -nonce="$NONCE" -format=json -) || die "key share not accepted"
  unset SHARE
  [[ $(jq -r .complete <<< "$out") == true ]] && { ENCODED=$(jq -r .encoded_token <<< "$out"); break; }
  ok "share $i accepted ($(jq -r .progress <<< "$out")/$(jq -r .required <<< "$out"))"
done
[[ -n $ENCODED ]] || die "root token generation did not complete"
ROOT=$(bn operator generate-root -decode="$ENCODED" -otp="$OTP" 2>/dev/null | tr -d '\r\n') || die "decode failed"
unset OTP ENCODED

b() { docker exec -i -e BAO_TOKEN="$ROOT" cs-openbao bao "$@"; }
b policy read cs-admin </dev/null >/dev/null 2>&1 || die "policy cs-admin missing (step 18b not run?)"
printf '%s' "$PW" | b write "auth/userpass/users/$ADMIN" password=- token_policies=cs-admin >/dev/null \
  || die "could not set the password"
unset PW
ok "password set for OpenBao administrator $ADMIN"
