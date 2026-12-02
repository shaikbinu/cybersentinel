# Cyber Sentinel — Enterprise Security Platform

Single-tenant security platform: SOC operations, local-first AI investigations, Active Directory
assessment, vulnerability, identity and compliance modules, with human-approved response.

The approved architecture and technical design package is kept outside this repository
(see `docs/architecture/README.md` for the link). This repository holds the code that implements it,
one phase at a time.

## Current status

Phase 1 — infrastructure and hardening of VM2. See `docs/status-register.md` for what is planned,
implemented, tested, partial or blocked. Nothing here is production-ready until the register says
**tested**.

## Layout

| Path | Contents |
| --- | --- |
| `deploy/bootstrap.sh` | First run on a vanilla Ubuntu Server 24.04 host |
| `deploy/ansible/` | Host configuration, run locally on VM2 (`-c local`) |
| `deploy/compose/` | Docker Compose stacks per zone (data, edge, monitoring, app) |
| `deploy/config/` | Service configuration templates |
| `deploy/images/` | Small custom images built locally (PostgreSQL + pgBackRest, Squid) |
| `deploy/verify/` | Phase acceptance checks |
| `deploy/watchdog/` | Heartbeat checker that runs on a host *outside* VM2 |
| `docs/` | ADRs, runbooks, status register |
| `versions.lock.yaml` | Every pinned version and image digest |

Later phases add `backend/`, `frontend/`, `collector/`, `detections/` and `ai/`.

## Quick start (phase 1)

```bash
# On VM2 (Ubuntu Server 24.04 LTS, minimal), as the admin user:
git clone https://github.com/shaikbinu/cybersentinel.git /opt/cybersentinel-src
cd /opt/cybersentinel-src
cp deploy/ansible/inventory/tsh/group_vars/all.example.yml deploy/ansible/inventory/tsh/group_vars/all.yml
$EDITOR deploy/ansible/inventory/tsh/group_vars/all.yml   # fill every value marked CHANGE_ME
sudo deploy/bootstrap.sh
sudo deploy/verify/phase1-checks.sh
```

Full procedure: `docs/runbooks/phase1-install.md`.

## Rules

- No secrets, certificates, keys or customer data in this repository. `gitleaks` runs in CI and as a
  pre-commit hook.
- Customer-specific values live only in `deploy/ansible/inventory/<site>/group_vars/all.yml`
  (git-ignored) and on the host.
- Product branding is "Cyber Sentinel" only.
