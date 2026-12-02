# Implementation status register

States: planned · implemented · tested · partial · blocked. "Tested" means verified on VM2 with
`deploy/verify/phase1-checks.sh` output recorded here.

| Capability | State | Evidence / notes |
| --- | --- | --- |
| Base OS hardening (steps 1-9) | implemented | Done by operator; verified by step 12 |
| Docker zone networks | implemented | Step 13 |
| nftables guard for Docker traffic | implemented | Step 14 |
| Internal CA and service certificates | implemented | Step 15; moves to OpenBao PKI in phase 2 |
| OpenBao | implemented | Steps 17-18; AppRole integration in phase 2 |
| PostgreSQL 16 + pgvector + TLS | implemented | Step 17 |
| OpenSearch (security plugin, TLS) | implemented | Step 17 |
| NATS JetStream (TLS, auth) | implemented | Step 17 |
| Valkey (TLS, ACL) | implemented | Step 17 |
| NGINX + wildcard TLS | implemented | Step 19 |
| Squid egress proxy | implemented | Step 19; allowlist empty by design |
| Ollama production service | implemented | Step 20; no models |
| Prometheus / Alertmanager / Grafana | implemented | Step 21 |
| Per-service exporters (PostgreSQL, OpenSearch, NATS) | planned | Container health covered by textfile metrics |
| Backups (pgBackRest + restic) | implemented | Step 22; offsite target pending |
| OpenBao raft snapshots | partial | File-level copy only; snapshots with AppRole in phase 2 |
| Restore test | implemented | Step 23 |
| External watchdog | implemented | Step 24; host to be chosen |
| Image digest pinning | planned | Step 25 on VM2 |
| Phase 1 acceptance | planned | Step 26 output pending |
