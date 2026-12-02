#!/usr/bin/env bash
# Step 20: production Ollama as a native service, bound to the AI bridge, with no internet access.
# No models are installed in phase 1; models arrive through the controlled lifecycle in phase 6a.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
require_set CS_OLLAMA_VERSION

if ! command -v ollama >/dev/null || [[ $(ollama --version 2>/dev/null) != *"$CS_OLLAMA_VERSION"* ]]; then
  log "installing Ollama $CS_OLLAMA_VERSION from the official release"
  tmp=$(mktemp -d)
  curl -fsSL https://ollama.com/install.sh -o "$tmp/install.sh"
  log "install script saved to $tmp/install.sh (sha256 $(sha256sum "$tmp/install.sh" | cut -d' ' -f1))"
  OLLAMA_VERSION="$CS_OLLAMA_VERSION" sh "$tmp/install.sh"
fi

install -d -o ollama -g ollama -m 0750 /data/ollama/prod/models
install -d /etc/systemd/system/ollama.service.d
cat > /etc/systemd/system/ollama.service.d/cyber-sentinel.conf <<UNIT
# Managed by deploy/steps/20-ollama.sh
[Unit]
After=docker.service cs-guard.service
Wants=docker.service

[Service]
Environment="OLLAMA_HOST=$CS_AI_BRIDGE_IP:11434"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_MAX_LOADED_MODELS=2"
Environment="OLLAMA_MAX_QUEUE=100"
Environment="OLLAMA_KEEP_ALIVE=30m"
Environment="OLLAMA_MODELS=/data/ollama/prod/models"
Environment="HTTPS_PROXY="
Environment="HTTP_PROXY="
# Wait until Docker has created the cs-ai bridge address
ExecStartPre=/bin/sh -c 'for i in \$(seq 60); do ip -4 addr show cs-ai | grep -q $CS_AI_BRIDGE_IP && exit 0; sleep 2; done; exit 1'
AllowedCPUs=$CS_OLLAMA_CPUS
MemoryMax=$CS_OLLAMA_MEMORY_MAX
IPAddressDeny=any
IPAddressAllow=localhost $CS_NET_AI
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=/data/ollama /usr/share/ollama
UNIT
systemctl daemon-reload
systemctl enable ollama >/dev/null
systemctl restart ollama
sleep 3
systemctl is-active --quiet ollama || { journalctl -u ollama -n 30 --no-pager; die "ollama failed to start"; }
ss -ltn | grep -q "$CS_AI_BRIDGE_IP:11434" && ok "Ollama listening on $CS_AI_BRIDGE_IP:11434 only" || die "Ollama is not on the bridge address"
ss -ltn | grep -Eq '(0\.0\.0\.0|\*|127\.0\.0\.1):11434' && die "Ollama is listening on an unexpected address" || true
curl -fsS "http://$CS_AI_BRIDGE_IP:11434/api/version" && echo
ok "Ollama $(ollama --version 2>/dev/null | awk '{print $NF}') installed, no models yet"
