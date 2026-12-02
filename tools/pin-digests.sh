#!/usr/bin/env bash
# Resolve every image in deploy/images.env to its digest and rewrite the file as tag@sha256:...
# Run on VM2 (needs Docker and registry access), review the diff, commit.
set -euo pipefail
f="$(cd "$(dirname "$0")/.." && pwd)/deploy/images.env"
tmp=$(mktemp)
while IFS= read -r line; do
  if [[ $line =~ ^(IMG_[A-Z_]+)=([^@[:space:]]+)(@sha256:[a-f0-9]+)?$ ]]; then
    name=${BASH_REMATCH[1]} ref=${BASH_REMATCH[2]}
    docker pull -q "$ref" >/dev/null
    digest=$(docker image inspect -f '{{index .RepoDigests 0}}' "$ref" | cut -d@ -f2)
    echo "$name=$ref@$digest" >> "$tmp"; echo "pinned $ref@$digest"
  else
    echo "$line" >> "$tmp"
  fi
done < "$f"
mv "$tmp" "$f"
