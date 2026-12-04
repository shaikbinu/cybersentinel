# Cyber Sentinel — Enterprise Security Platform

Single-tenant security platform: SOC operations, local-first AI investigations, Active Directory
assessment, vulnerability, identity and compliance modules, with human-approved response.

The approved architecture and technical design package is kept outside this repository
(see `docs/architecture/README.md` for the link). This repository holds the code that implements it,
one phase at a time.

## Current status

Phase 1 (infrastructure and hardening of VM2) is tested. Phase 2 builds the application module by module; module 1
(sign-in with MFA, roles, audit log, core API, SOC console shell) is in `backend/` and `frontend/`. See `docs/status-register.md` for what is planned,
implemented, tested, partial or blocked. Nothing here is production-ready until the register says
**tested**.

## Layout

| Path | Contents |
| --- | --- |
| `deploy/steps/` | Numbered install steps 12-23, run in order on VM2 |
| `deploy/lib/` | Shared shell helpers |
| `deploy/compose/` | Docker Compose stacks per zone (data, edge, monitoring, app) |
| `deploy/config/` | Service configuration templates |
| `deploy/images/` | Small custom images built locally (PostgreSQL + pgBackRest, Squid) |
| `deploy/verify/` | Phase acceptance checks |
| `deploy/watchdog/` | Heartbeat checker that runs on a host *outside* VM2 |
| `docs/` | ADRs, runbooks, status register |
| `deploy/images.env` | Every pinned container image (digests added by `tools/pin-digests.sh`) |

Later phases add `backend/`, `frontend/`, `collector/`, `detections/` and `ai/`.

## Quick start (phase 1)

Follow `docs/runbooks/phase1-install.md` step by step on VM2 (Ubuntu Server 24.04): steps 1 to 9
prepare the host, steps 10 to 27 run `deploy/steps/*.sh` in order and end with
`deploy/verify/phase1-checks.sh`. Site values live in `/etc/cybersentinel/site.env` on the host.

## Rules

- No secrets, certificates, keys or customer data in this repository. `gitleaks` runs in CI and as a
  pre-commit hook.
- Customer-specific values live only on the host in `/etc/cybersentinel/site.env`.
- Product branding is "Cyber Sentinel" only.
