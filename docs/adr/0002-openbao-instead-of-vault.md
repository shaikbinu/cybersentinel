# ADR 0002: OpenBao instead of HashiCorp Vault
Status: Accepted (2 Dec 2026)
Context: HashiCorp Vault 1.14+ is under the Business Source Licence 1.1.
Decision: Use OpenBao (MPL 2.0), API compatible with Vault.
Consequences: Manual unseal by 3 of 5 custodians after restarts. In phase 1, services read credentials
from root-only files so the platform runs while OpenBao is sealed; services move to OpenBao AppRole in phase 2.
Phase 1 issues internal TLS certificates from an OpenSSL CA on VM2; OpenBao PKI replaces it in phase 2.
