#!/usr/bin/env bash
# Step 33 (phase 2, module 5): install the local AI model.
#  - gives the production Ollama more CPU on a 32+ vCPU host (CPU-only inference)
#  - starts the staging Ollama (deploy/compose/ai.yml), which downloads the model through the Squid egress proxy
#    (registry.ollama.ai and its file host only, for the staging container only)
#  - verifies every model file against its SHA-256 digest and copies it to the production Ollama, which has no
#    internet access, then stops the staging Ollama again
#  - checks the whole path end to end: API -> AI Gateway -> production Ollama, recorded in the AI audit trail
# Usage: deploy/steps/33-ai-models.sh [model]   (default: CS_AI_MODEL from site.env, else qwen3:30b)
# Re-running is safe: files already present are verified and kept.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
set -a; source "$CS_REPO_DIR/deploy/images.env"; set +a
cd "$CS_REPO_DIR/deploy/compose" || exit 1
model=${1:-${CS_AI_MODEL:-qwen3:30b}}
[[ $model =~ ^[a-z0-9][a-z0-9._/-]*(:[a-zA-Z0-9._-]+)?$ ]] || die "unexpected model name: $model"
[[ $model == *:* ]] || model="$model:latest"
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
log "downloading $model in the staging Ollama (several GB; progress below)"
compose -f ai.yml up -d ollama-stage
trap 'compose -f ai.yml stop ollama-stage >/dev/null 2>&1 || true' EXIT
for _ in $(seq 30); do docker exec cs-ollama-stage ollama list >/dev/null 2>&1 && break; sleep 2; done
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
chown -R ollama:ollama "$CS_DATA/ollama/prod"
compose -f ai.yml stop ollama-stage >/dev/null
trap - EXIT
ok "staging Ollama stopped (it runs only during downloads)"

if [[ ${CS_AI_MODEL:-} != "$model" ]]; then
  if grep -q '^CS_AI_MODEL=' "$CS_SITE_ENV"; then sed -i "s|^CS_AI_MODEL=.*|CS_AI_MODEL=$model|" "$CS_SITE_ENV"
  else printf '\n# Local AI model served by the AI Gateway (module 5, step 33)\nCS_AI_MODEL=%s\n' "$model" >> "$CS_SITE_ENV"; fi
  export CS_AI_MODEL=$model
fi
systemctl restart ollama
sleep 3
curl -fsS "http://$CS_AI_BRIDGE_IP:11434/api/tags" | grep -q "\"$model\"" && ok "production Ollama serves $model" \
  || die "production Ollama does not list $model"
compose -f app.yml up -d ai-gateway
wait_healthy cs-ai-gateway 24

log "end-to-end check: API -> AI Gateway -> $model (the first answer loads the model and can take a few minutes)"
docker exec cs-api python -m cybersentinel.cli ai-check || die "AI check failed (docker logs cs-ai-gateway)"
ok "local AI ready: open an incident in the console and use \"Summarise with local AI\""
