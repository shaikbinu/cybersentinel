#!/usr/bin/env bash
# Step 35 (phase 2, optional): approve internet destinations for added integrations from the server's command line.
#
# Normally this is done on the Integrations page (Internet access: administrator, fresh MFA code, a second
# administrator when there is one); the cs-egress-sync timer then applies it. This step is the command-line
# alternative and the way to review or revoke everything at once. Approved hosts are added to the egress proxy
# allowlist for the intel worker (172.31.20.30) only; every decision is in the audit log.
#
#   sudo deploy/steps/35-egress.sh            review waiting hosts one by one
#   sudo deploy/steps/35-egress.sh --list     show every host and its state
#   sudo deploy/steps/35-egress.sh --revoke HOST
#   sudo deploy/steps/35-egress.sh --approve HOST   (a host refused earlier)
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site

list=$CS_CONFIG/squid/integration-egress.txt
host_re='^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$'
by=${SUDO_USER:-root}
egress() { docker exec cs-api python -m cybersentinel.egress "$@"; }

write_list() { # rewrite in place (same inode, so the proxy's read-only bind mount sees it), then reload the proxy
  if [[ -x /usr/local/sbin/cs-egress-sync ]]; then
    /usr/local/sbin/cs-egress-sync && ok "egress proxy allowlist applied"; return
  fi
  local tmp
  tmp=$(mktemp)
  { echo "# Approved by an administrator with deploy/steps/35-egress.sh; one host per line"; egress approved; } > "$tmp"
  grep -Ev '^#' "$tmp" | grep -Evq "$host_re" && { rm -f "$tmp"; die "unexpected host name in the approved list"; }
  cat "$tmp" > "$list"; rm -f "$tmp"
  docker exec cs-squid squid -k reconfigure && ok "egress proxy reloaded ($(grep -vc '^#' "$list") integration hosts)"
}

[[ -e $list ]] || die "run deploy/steps/30-app.sh first"
case "${1:-}" in
  --list)
    printf '%-10s %-40s %s\n' STATE HOST "USED BY"
    egress list | while IFS=$'\t' read -r st host users _; do printf '%-10s %-40s %s\n' "$st" "$host" "$users"; done
    exit 0 ;;
  --revoke)
    [[ ${2:-} =~ $host_re ]] || die "usage: $0 --revoke HOST"
    egress decide "$2" rejected "$by" || die "unknown host $2"
    write_list; ok "$2 revoked"; exit 0 ;;
  --approve)
    [[ ${2:-} =~ $host_re ]] || die "usage: $0 --approve HOST"
    read -rp "Allow the intel worker to reach https://$2 ? Type yes: " answer </dev/tty
    [[ $answer == yes ]] || die "not approved"
    egress decide "$2" approved "$by" || die "unknown host $2 (add the integration in the console first)"
    write_list; ok "$2 approved"; exit 0 ;;
  "") ;;
  *) die "usage: $0 [--list | --revoke HOST | --approve HOST]" ;;
esac

pending=0
while IFS=$'\t' read -r st host users requested_by; do
  [[ $st == pending ]] || continue
  [[ $host =~ $host_re ]] || { warn "skipping invalid host name"; continue; }
  pending=$((pending + 1))
  echo
  echo "Integration(s): $users (requested by $requested_by in the console)"
  echo "Allow the intel worker to reach https://$host ?"
  echo "Only indicators (IP addresses, domains, file hashes) and the service's API key are sent there."
  read -rp "Type yes to approve, no to refuse, Enter to decide later: " answer </dev/tty
  case "$answer" in
    yes) egress decide "$host" approved "$by" && ok "$host approved" ;;
    no) egress decide "$host" rejected "$by" && ok "$host refused" ;;
    *) echo "  left waiting" ;;
  esac
done < <(egress list)
[[ $pending -gt 0 ]] || ok "no destinations waiting for approval"
write_list
