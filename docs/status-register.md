# Implementation status register

States: planned · implemented · tested · partial · blocked. "Tested" means verified on VM2 with
`deploy/verify/phase1-checks.sh` output recorded here.

| Capability | State | Evidence / notes |
| --- | --- | --- |
| Base OS hardening (steps 1-9) | tested | VM2 172.16.30.195, Asia/Dubai, sdb 1 TB at /data; UFW + SSH key-only (csadmin) verified by checks |
| Docker zone networks | tested | Step 13 |
| nftables guard for Docker traffic | tested | Step 14; CS_USER_NETS = LAN + admin VPN 10.212.133.0/24 |
| Internal CA and service certificates | tested | Step 15; moves to OpenBao PKI in phase 2 |
| OpenBao | tested | Steps 17-18; re-sealed and unsealed after reboot; AppRole integration in phase 2 |
| PostgreSQL 17 + pgvector + TLS | tested | Step 17; non-TLS rejected, TLS + password accepted |
| OpenSearch (security plugin, TLS) | tested | Step 17 |
| NATS JetStream (TLS, auth) | tested | Step 17 (alpine image for the healthcheck) |
| Valkey (TLS, ACL) | tested | Step 17 |
| NGINX + wildcard TLS | tested | Step 19; reachable from LAN and admin VPN |
| Squid egress proxy | tested | Step 19; allowlist empty by design, non-allowlisted host refused |
| Ollama production service | tested | Step 20; 0.40.16, no models, no internet |
| Prometheus / Alertmanager / Grafana | tested | Step 21; alert email deferred (CS_SMTP_HOST=NONE) |
| Per-service exporters (PostgreSQL, OpenSearch, NATS) | planned | Container health covered by textfile metrics |
| Backups (pgBackRest + restic) | tested | Step 22; offsite target pending (CS_RESTIC_REPOSITORY=NONE) |
| OpenBao raft snapshots | partial | File-level copy only; snapshots with AppRole in phase 2 |
| Restore test | tested | Step 23 passed 2026-12-04 |
| Alert email | blocked | Waiting for mail relay and SOC mailbox; see runbook "Alert email later" |
| External watchdog | planned | Step 24 deferred until alert email exists; host: Wazuh 172.16.30.170 |
| Image digest pinning | tested | Step 25; digests in deploy/images.env |
| Phase 1 acceptance | tested | Step 26: 41 passed, 0 failed on 2026-12-04, including the step 27 reboot test |
