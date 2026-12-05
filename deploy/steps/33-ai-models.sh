#!/usr/bin/env bash
# Step 33 (phase 2, module 5): install the local AI model.
#  - gives the production Ollama more CPU on a 32+ vCPU host (CPU-only inference)
#  - starts the staging Ollama (deploy/compose/ai.yml), which downloads the model through the Squid egress proxy
#    (registry.ollama.ai and its file host only, for the staging container only)
#  - verifies every model file against its SHA-256 digest and copies it to the production Ollama, which has no
#    internet access, then stops the staging Ollama again
#  - checks the whole path end to end: API -> AI Gateway -> production Ollama, recorded in the AI audit trail
# Usage: deploy/steps/33-ai-models.sh [model]
#   no argument: the analyst model (CS_AI_MODEL, default qwen3:30b) and the knowledge-search embedding model
#   (CS_AI_EMBED_MODEL, default qwen3-embedding:0.6b, module 6); with an argument: only that model, which becomes
#   CS_AI_EMBED_MODEL if its name contains "embed", else CS_AI_MODEL.
# Re-running is safe: files already present are verified and kept.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
set -a; source "$CS_REPO_DIR/deploy/images.env"; set +a
cd "$CS_REPO_DIR/deploy/compose" || exit 1
if [[ $# -gt 0 ]]; then models=("$1"); else models=("${CS_AI_MODEL:-qwen3:30b}" "${CS_AI_EMBED_MODEL:-qwen3-embedding:0.6b}"); fi
for i in "${!models[@]}"; do
  [[ ${models[i]} =~ ^[a-z0-9][a-z0-9._/-]*(:[a-zA-Z0-9._-]+)?$ ]] || die "unexpected model name: ${models[i]}"
  [[ ${models[i]} == *:* ]] || models[i]="${models[i]}:latest"
done
stage=$CS_DATA/ollama/stage/models
prod=$CS_DATA/ollama/prod/models

# CPU-only inference: on a 32+ vCPU host give Ollama half the CPUs (the default 16-23 is sized for 24 vCPUs).
if (( $(nproc) >= 32 )) && [[ ${CS_OLLAMA_CPUS:-} == 16-23 ]]; then
  last=$(( $(nproc) - 1 ))
  log "giving the production Ollama CPUs 16-$last (was 16-23) and 48G memory in $CS_SITE_ENV"
  sed -i "s/^CS_OLLAMA_CPUS=.*/CS_OLLAMA_CPUS=16-$last/" "$CS_SITE_ENV"
  grep -q '^CS_OLLAMA_MEMORY_MAX=40G' "$CS_SITE_ENV" && sed -i 's/^CS_OLLAMA_MEMORY_MAX=40G/CS_OLLAMA_MEMORY_MAX=48G/' "$CS_SITE_ENV"
  "$CS_REPO_DIR/deploy/steps/20-ollama.sh"
fi

log "updating configuration (Squid allowlist for the staging Ollama)"
"$CS_REPO_DIR/deploy/steps/16-render-config.sh"
compose -f edge.yml up -d --force-recreate squid
wait_healthy cs-squid 24

install -d -m 0750 "$stage"
compose -f ai.yml up -d ollama-stage
trap 'compose -f ai.yml stop ollama-stage >/dev/null 2>&1 || true' EXIT
for _ in $(seq 30); do docker exec cs-ollama-stage ollama list >/dev/null 2>&1 && break; sleep 2; done
for model in "${models[@]}"; do
log "downloading $model in the staging Ollama (progress below)"
if ! docker exec cs-ollama-stage ollama pull "$model"; then
  warn "download failed. Hosts Squid refused for the staging Ollama:"
  docker logs --since 30m cs-squid 2>&1 | awk '$3 ~ /DENIED/ && $2 == "172.31.41.20" {print $6}' | sort | uniq -c >&2 || true
  die "model download failed (a refused host above must be approved before it is added to ollama-registry.txt)"
fi

log "verifying $model by SHA-256 and copying it to the production Ollama (no internet)"
python3 - "$stage" "$prod" "$model" <<'PY'
import hashlib, json, os, shutil, sys
stage, prod, model = sys.argv[1:4]
name, tag = model.rsplit(":", 1)
path = os.path.join("manifests", "registry.ollama.ai", *(name.split("/") if "/" in name else ["library", name]), tag)
manifest_file = os.path.join(stage, path)
manifest = json.load(open(manifest_file))
digests = [manifest["config"]["digest"]] + [l["digest"] for l in manifest["layers"]]
os.makedirs(os.path.join(prod, "blobs"), exist_ok=True)
total = 0
for d in digests:
    algo, want = d.split(":", 1)
    assert algo == "sha256", d
    fname = f"sha256-{want}"
    src, dst = os.path.join(stage, "blobs", fname), os.path.join(prod, "blobs", fname)
    def sha(p):
        h = hashlib.sha256()
        with open(p, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 22), b""):
                h.update(chunk)
        return h.hexdigest()
    if sha(src) != want:
        sys.exit(f"checksum mismatch for {fname}: refusing to promote")
    if not (os.path.exists(dst) and os.path.getsize(dst) == os.path.getsize(src) and sha(dst) == want):
        shutil.copyfile(src, dst + ".tmp")
        os.replace(dst + ".tmp", dst)
    total += os.path.getsize(dst)
os.makedirs(os.path.dirname(os.path.join(prod, path)), exist_ok=True)
shutil.copyfile(manifest_file, os.path.join(prod, path))
mdigest = hashlib.sha256(open(manifest_file, "rb").read()).hexdigest()
print(f"{model} manifest sha256:{mdigest}, {len(digests)} files, {total / 1e9:.1f} GB verified")
with open("/etc/cybersentinel/ai-models.lock", "a") as f:
    f.write(f"{model} sha256:{mdigest}\n")
PY
done
chown -R ollama:ollama "$CS_DATA/ollama/prod"
compose -f ai.yml stop ollama-stage >/dev/null
trap - EXIT
ok "staging Ollama stopped (it runs only during downloads)"

set_site() { # name value comment
  if grep -q "^$1=" "$CS_SITE_ENV"; then sed -i "s|^$1=.*|$1=$2|" "$CS_SITE_ENV"
  else printf '\n# %s\n%s=%s\n' "$3" "$1" "$2" >> "$CS_SITE_ENV"; fi
  export "$1=$2"
}
for model in "${models[@]}"; do
  if [[ $model == *embed* ]]; then set_site CS_AI_EMBED_MODEL "$model" "Embedding model for the AI knowledge search (module 6, step 33)"
  else set_site CS_AI_MODEL "$model" "Local AI model served by the AI Gateway (module 5, step 33)"; fi
done
systemctl restart ollama
sleep 3
for model in "${models[@]}"; do
  curl -fsS "http://$CS_AI_BRIDGE_IP:11434/api/tags" | grep -q "\"$model\"" && ok "production Ollama serves $model" \
    || die "production Ollama does not list $model"
done
compose -f app.yml up -d ai-gateway ai-worker
wait_healthy cs-ai-gateway 24

log "end-to-end check: API -> AI Gateway -> ${CS_AI_MODEL} (the first answer loads the model and can take a few minutes)"
docker exec cs-api python -m cybersentinel.cli ai-check || die "AI check failed (docker logs cs-ai-gateway)"
ok "local AI ready: open an incident in the console and use \"Summarise with local AI\""
