#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables are used by the scripts that source this file
# Shared helpers for the phase 1 step scripts.
set -Eeuo pipefail
# Never stop silently: name the script, line and command that failed.
trap 'printf "\033[1;31m[error]\033[0m %s line %s: \"%s\" failed (exit %s)\n" "${BASH_SOURCE[0]##*/}" "$LINENO" "$BASH_COMMAND" "$?" >&2' ERR

CS_REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CS_SITE_ENV=/etc/cybersentinel/site.env
CS_ROOT=/opt/cybersentinel   # on the OS disk (root LV); a separate app disk is optional
CS_DATA=/data                # data disk (LABEL=csdata, xfs)
CS_SECRETS=$CS_ROOT/secrets
CS_PKI=$CS_ROOT/pki
CS_CONFIG=$CS_ROOT/config
CS_BACKUP=$CS_ROOT/backup
CS_TLS_DIR=$CS_ROOT/certs   # wildcard.tsh.ae.crt (full chain) + wildcard.tsh.ae.key

# Fixed addressing of the Docker zone networks (see docs/adr/0004-ollama-bridge-ip.md)
CS_NET_EDGE=172.31.10.0/24;    CS_SQUID_IP=172.31.10.10; CS_NGINX_IP=172.31.10.5
CS_WAZUH_CONN_IP=172.31.10.20   # Wazuh connector (module 2): the only container allowed to reach Wazuh
CS_AD_CONN_IP=172.31.10.21      # AD collector (module 7): the only container allowed to reach the domain controllers
CS_FGT_CONN_IP=172.31.10.22     # FortiGate connector (module 8): only to the FortiGate address(es) set in the console
CS_NDR_CONN_IP=172.31.10.23     # Clear NDR connector (module 8): only to the Clear NDR address set in the console
CS_PAN_CONN_IP=172.31.10.24     # Palo Alto connector: only to the Palo Alto firewall address(es) set in the console
CS_VEEAM_CONN_IP=172.31.10.25   # Veeam connector: only to the Veeam backup server address set in the console
CS_MISP_CORE_IP=172.31.20.40  # MISP core (module 4): the only MISP container allowed to use Squid (CIRCL feed)
CS_NET_APP=172.31.20.0/24
CS_NET_DATA=172.31.30.0/24
CS_NET_AI=172.31.40.0/24;      CS_AI_BRIDGE_IP=172.31.40.1; CS_GATEWAY_IP=172.31.40.10
CS_NET_AI_STAGE=172.31.41.0/24
CS_NET_MGMT=172.31.50.0/24;    CS_MGMT_BRIDGE_IP=172.31.50.1

log()  { printf '\033[1;36m[cs]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[ok]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[warn]\033[0m %s\n' "$*" >&2; }
die()  { printf '\033[1;31m[fail]\033[0m %s\n' "$*" >&2; exit 1; }

require_root() { [[ $EUID -eq 0 ]] || die "run as root (sudo)"; }

load_site() {
  [[ -f $CS_SITE_ENV ]] || die "$CS_SITE_ENV missing: copy deploy/site.env.example there and fill it in"
  set -a
  # shellcheck disable=SC1090
  source "$CS_SITE_ENV"
  set +a
}

# Domain controller addresses for the AD collector, one per line on stdin: prints them back if every line is a
# private (RFC 1918) IPv4 address outside this server's container networks (172.31.0.0/16), at most 4; fails otherwise.
valid_dc_list() { # [max, default 4]
  python3 -c '
import ipaddress, sys
nets = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
own = ipaddress.ip_network("172.31.0.0/16")
out = []
for line in sys.stdin.read().split():
    a = ipaddress.ip_address(line)
    if a.version != 4 or not any(a in n for n in nets) or a in own:
        sys.exit(1)
    if str(a) not in out:
        out.append(str(a))
if len(out) > int(sys.argv[1]):
    sys.exit(1)
print("\n".join(out))' "${1:-4}"
}

# "IP PORT" lines (FortiGate, Clear NDR addresses from the console) -> validated "IP . PORT" lines for nftables.
# Private IPv4 only, never 172.31/16, ports 1-65535, at most $1 pairs. Exit 1 on anything else.
valid_target_list() { # max
  python3 -c '
import ipaddress, sys
nets = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")]
own = ipaddress.ip_network("172.31.0.0/16")
out = []
for line in sys.stdin.read().splitlines():
    if not line.strip():
        continue
    ip, port = line.split()
    a, p = ipaddress.ip_address(ip), int(port)
    if a.version != 4 or not any(a in n for n in nets) or a in own or not 1 <= p <= 65535:
        sys.exit(1)
    if f"{a} . {p}" not in out:
        out.append(f"{a} . {p}")
if len(out) > int(sys.argv[1]):
    sys.exit(1)
print("\n".join(out))' "$1"
}

# Add or change one setting in site.env (and export it for this run).
set_site() { # name value comment
  if grep -q "^$1=" "$CS_SITE_ENV"; then sed -i "s|^$1=.*|$1=$2|" "$CS_SITE_ENV"
  else printf '\n# %s\n%s=%s\n' "$3" "$1" "$2" >> "$CS_SITE_ENV"; fi
  export "$1=$2"
}

require_set() {
  local v
  for v in "$@"; do
    [[ -n ${!v:-} && ${!v} != *CHANGE_ME* ]] || die "set $v in $CS_SITE_ENV"
  done
}

# Write a random secret once; never overwrite an existing one.
make_secret() {
  local name=$1 len=${2:-32} f="$CS_SECRETS/$1"
  if [[ ! -s $f ]]; then
    umask 077
    openssl rand -base64 $((len * 2)) | tr -dc 'A-Za-z0-9' | head -c "$len" > "$f"
    chmod 0444 "$f"   # readable inside containers; protected on the host by the 0700 directory
    log "generated secret $name"
  fi
}

secret() { cat "$CS_SECRETS/$1"; }

# One compose project spans data/edge/monitoring files, so the other files' containers are not orphans.
export COMPOSE_IGNORE_ORPHANS=True
compose() { docker compose --project-name cybersentinel --env-file "$CS_REPO_DIR/deploy/images.env" --env-file "$CS_SITE_ENV" "$@"; }

# uid of a named user inside an image, used to set ownership of bind-mounted data directories
image_uid() { docker run --rm --entrypoint sh "$1" -c "id -u $2"; }

wait_healthy() {
  local c=$1 tries=${2:-60}
  for ((i = 0; i < tries; i++)); do
    [[ $(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null) == healthy ]] && { ok "$c healthy"; return 0; }
    sleep 5
  done
  docker logs --tail 50 "$c" >&2 || true
  die "$c did not become healthy"
}
