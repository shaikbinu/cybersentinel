#!/usr/bin/env bash
# Step 15: generate service passwords and an internal CA with TLS certificates for the data services.
# Re-running keeps existing secrets and certificates; it only creates what is missing.
source "$(dirname "$0")/../lib/common.sh"
require_root; load_site
umask 077

for s in postgres_admin postgres_app opensearch_admin valkey_app nats_app grafana_admin restic; do make_secret "$s" 32; done
# bcrypt hash of the OpenSearch admin password for internal_users.yml
[[ -s $CS_SECRETS/opensearch_admin.bcrypt ]] || {
  htpasswd -bnBC 12 "" "$(secret opensearch_admin)" | tr -d ':\n'  > "$CS_SECRETS/opensearch_admin.bcrypt"
  chmod 0444 "$CS_SECRETS/opensearch_admin.bcrypt"; }

# Internal CA (RSA 3072, 10 years). Key stays root-only on the encrypted app disk.
if [[ ! -s $CS_PKI/ca.key ]]; then
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$CS_PKI/ca.key"
  openssl req -x509 -new -key "$CS_PKI/ca.key" -sha256 -days 3650 \
    -subj "/O=Cyber Sentinel/CN=Cyber Sentinel Internal CA ($CS_SITE)" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out "$CS_PKI/ca.crt"
  ok "internal CA created"
fi
chmod 0600 "$CS_PKI/ca.key"; chmod 0644 "$CS_PKI/ca.crt"

issue() { # name "DNS:a,DNS:b,IP:c" [clientAuth]
  local n=$1 san=$2 eku="serverAuth,clientAuth" d="$CS_PKI/$1"
  install -d -m 0755 "$d"
  [[ -s $d/tls.crt ]] && openssl x509 -in "$d/tls.crt" -noout -checkend 2592000 >/dev/null && { ok "cert $n present"; return; }
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$d/tls.key"
  openssl req -new -key "$d/tls.key" -subj "/O=Cyber Sentinel/OU=platform/CN=$n" -out "$d/tls.csr"
  openssl x509 -req -in "$d/tls.csr" -CA "$CS_PKI/ca.crt" -CAkey "$CS_PKI/ca.key" -CAcreateserial -days 825 -sha256 \
    -extfile <(printf "subjectAltName=%s\nextendedKeyUsage=%s\nkeyUsage=digitalSignature,keyEncipherment\n" "$san" "$eku") \
    -out "$d/tls.crt" 2>/dev/null
  # OpenSearch needs PKCS#8 keys
  openssl pkcs8 -topk8 -nocrypt -in "$d/tls.key" -out "$d/tls.pk8.key"
  cp "$CS_PKI/ca.crt" "$d/ca.crt"
  rm -f "$d/tls.csr"
  # Readable inside containers; the 0700 pki directory protects them on the host
  chmod 0444 "$d"/tls.key "$d"/tls.pk8.key "$d"/tls.crt "$d"/ca.crt
  ok "cert $n issued"
}
issue openbao    "DNS:openbao,DNS:localhost,IP:127.0.0.1"
issue postgres   "DNS:postgres,DNS:localhost,IP:127.0.0.1"
issue opensearch "DNS:opensearch,DNS:localhost,IP:127.0.0.1"
issue os-admin   "DNS:os-admin"
issue nats       "DNS:nats,DNS:localhost,IP:127.0.0.1"
issue valkey     "DNS:valkey,DNS:localhost,IP:127.0.0.1"
ok "secrets in $CS_SECRETS, certificates in $CS_PKI"
