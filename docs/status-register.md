# Implementation status register

States: planned · implemented · tested · partial · blocked. "Tested" means verified on VM2 with
`deploy/verify/phase1-checks.sh` (phase 1) or the module's `deploy/verify/phase2-*-checks.sh` output recorded here.

| Capability | State | Evidence / notes |
| --- | --- | --- |
| Base OS hardening (steps 1-9) | tested | VM2 172.16.30.195, Asia/Dubai, sdb 1 TB at /data; UFW + SSH key-only (csadmin) verified by checks |
| Docker zone networks | tested | Step 13 |
| nftables guard for Docker traffic | tested | Step 14; CS_USER_NETS = LAN + admin VPN 10.212.133.0/24. Fixed 4 Dec 2026: console rule now matches only new DNATed connections (it had dropped replies to container egress) |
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

## Phase 2: application

| Capability | State | Evidence / notes |
| --- | --- | --- |
| M1 Core API skeleton (`/api/v1`, problem+json errors, request ids, OpenAPI at `/api/v1/docs`) | implemented | Step 30; backend tests in CI |
| M1 Local accounts, Argon2id, mandatory TOTP MFA, lockout | implemented | `backend/tests/test_auth.py` |
| M1 Sessions (8 h absolute, 30 min idle, rotation after MFA, CSRF header) | implemented | `backend/tests/test_auth.py` |
| M1 RBAC: 7 roles, permission matrix from design section 17, deny by default | implemented | `test_rbac.py` route x role matrix; `test_route_permissions.py` |
| M1 Hash-chained, append-only audit log | implemented | `test_audit.py` (chain, triggers, tamper detection) |
| M1 Animations on by default (RDP reports reduced motion); Account > Display: On / Auto / Off; wall display always animates | tested | Confirmed by SB on VM2, 4 Dec 2026 |
| M1 SOC console shell: sign-in, MFA enrolment, grouped navigation (all design areas), users and roles, audit log, health | implemented | `frontend` tests; served by NGINX from /opt/cybersentinel/console |
| M1 SOC Overview: KPI tiles, threat map, severity, alert trend, data sources, findings, threat feed, top assets, health strip | implemented | `/api/v1/dashboard/overview`; SOC panels show empty states until connectors (module 2+) supply data; no sample data |
| M1 Deployment on VM2 (step 30, `phase2-m1-checks.sh`) | tested | 30 passed, 0 failed on 2026-12-04 (phase 1 still 41/41); SB signed in with MFA and accepted the console |
| OIDC single sign-on (Entra ID) | planned | Optional; with module 8 (M365/Entra) |
| Break-glass incident access for Platform Administrators | planned | Module 3 (incidents) |
| Public threat feed worker (CISA KEV + NVD) through Squid, live threats ticker, radar map, wall display | tested | 4 Dec 2026: 200 KEV + 101 NVD items fetched; `cs-intel` container; only it may reach the two feed hosts (`deploy/config/squid/intel-feeds.txt`); checks now 30 |
| M2 Wazuh connector: alerts (level 7+, recent window, daily indices) and agents, read-only, pinned certificates | tested | 4 Dec 2026 on VM2: `phase2-m2-checks.sh` 17 passed; 25 agents (23 active), 676 alerts in 24 h (388 medium, 288 high) |
| M2 SOC Overview with Wazuh: alerts and critical KPIs, endpoints, severity, hourly trend, top assets, latest alerts | tested | `test_wazuh.py`, console tests; hidden from roles without incident access |
| M2 Alert noise control: audited suppression list (rule, agent, group), agent queue rules 202/203/204 suppressed by default into Agent health, noisiest rules/agents page and CLI, "N suppressed" on the Overview | tested | Deployed on VM2 4 Dec 2026, `phase2-m2-checks.sh` 18 passed; SB reviewed the Overview with real data |
| M2 Noise policy: operational category (60602, 61110), host health (5108), MITRE-tagged and protected rule groups never suppressed (`CS_NOISE_PROTECTED_GROUPS`) | implemented | `test_noise.py` (7), console tests |
| M2 Current findings group repeated alerts by rule and endpoint (count, first and last seen), highest level first | tested | Reviewed by SB on VM2, 4 Dec 2026 |
| M3 Incidents: auto-open on level 12+ and correlation rules (password spraying, attack chain, spread), suppressed alerts excluded, dedup 24 h | implemented | `test_incidents.py` (8), ADR 0008 |
| M3 Incident triage: status, owner, notes, resolution required to close, all audited; Incidents page, Overview open incidents KPI | implemented | `test_incidents.py`, console tests |
| M4 Indicator feeds (abuse.ch Feodo Tracker, Spamhaus DROP) through Squid; internal ranges never listed | implemented | `test_intel.py`, ADR 0009 |
| M4 Correlation rule known_bad_ip (alert from a listed address opens an incident) | implemented | `test_intel.py` |
| M4 MISP on VM2 (core, web, modules, MariaDB, Valkey), CIRCL OSINT via Squid, web on 8443 (user networks), indicators pulled by cs-intel | tested | `phase2-m4-checks.sh` 16 passed on VM2, 4 Dec 2026 |
| M4 Threat Intelligence page: matches, lookup, sources, KEV and NVD | implemented | console tests |
| MISP backup: nightly mariadb-dump plus MISP configs, files and GnuPG keys in the restic snapshot | implemented | `cs-backup.sh`; deploy by re-running step 22 |
| M5 AI Gateway: the only component that talks to a model; token from the API only; model allowlist; local models only | implemented | `test_ai.py`, ADR 0010 |
| M5 AI decision audit trail (`core.ai_requests`: who, what object, full prompt and answer, model, timings) plus `ai.request` audit events | implemented | `test_ai.py`; read with `audit.read` at `/api/v1/ai/requests` |
| M5 Incident AI summary (local model, structured briefing, data framed as untrusted, labelled "verify before acting"); automatic for new and growing open incidents (cs-ai-worker, one at a time, cooldown and daily cap); hidden when AI is off | implemented | `test_ai.py`, console tests |
| M5 Staging Ollama downloads models through Squid (registry.ollama.ai and its file host, staging container only); SHA-256 verified copy to the offline production Ollama | implemented | Step 33; `phase2-m5-checks.sh` |
| M6 Knowledge search (RAG): closed incidents, CISA KEV, team runbooks; local embedding model qwen3-embedding:0.6b via the AI Gateway; indexed by cs-ai-worker | implemented | `test_knowledge.py`, ADR 0011 |
| M6 AI Analyst page (questions answered from the knowledge, with sources) and AI providers page (status, knowledge, runbooks, usage; external providers off) | implemented | console tests, `test_knowledge.py` |
| M6 AI-drafted runbooks from resolved incidents of the same pattern (worker) and "Draft with AI"; drafts unused until approved by a SOC lead or AI administrator, approval audited | implemented | `test_knowledge.py` (3), console tests |
| Integrations page: per-integration on/off (Wazuh, MISP, indicator feeds, public feeds), credentials into OpenBao via the API's AppRole, test connection run by the owning worker, certificate trust, status; admin only, audited; later connectors listed as coming soon | implemented | `test_integrations.py`, console tests, ADR 0012, `phase2-integrations-checks.sh` |
| Integrations: add, edit and remove from templates (VirusTotal, AlienVault OTX, AbuseIPDB, abuse.ch, feed by URL); built-in feeds editable; new internet destinations approved only on the server (step 35, intel worker only); indicator lookups from incidents (indicator only, internal values refused, rate limits, 24 h cache, audited, optional automatic) | implemented | `test_integrations.py`, console tests, ADR 0012 extension |
| Integrations page as compact rows (Edit opens settings and test); internet access approved on the page (admin, fresh MFA, second admin when present, public host names only, max 25, root host helper applies to the intel worker only); CISA KEV/NVD editable; advisory feeds (RSS/Atom) by URL | implemented | `test_integrations.py`, console tests, ADR 0012 change |
| M7 Active Directory assessment: read-only LDAPS/StartTLS collector (cs-ad), DC failover, pinned DC certificates, 30 checks with score, every 24 h or on request; plain LDAP POC mode (NTLM bind, not encrypted, audited, flagged); Active Directory and Password Audit pages; DCs, domain and service account on the Integrations page | implemented | `test_ad.py` (7), console tests, ADR 0013, `phase2-m7-checks.sh`; DC addresses edited on the dashboard (admin + fresh MFA, private IPv4, max 4, audited) and applied by root helper cs-firewall-sync to nftables set ad_dcs: TCP 636/389 only |
| M7 AD deep assessment on demand: administrator + fresh MFA code per run, scope shown first, audited; permissions/takeover (DCSync, domain root, AdminSDHolder, admin groups, DC OU, GPOs, owners), AD CS ESC1-5/7/9, exposure settings; report by area, print to PDF; read-only, nothing tried | implemented | `test_ad_deep.py` (4), console tests, ADR 0013 addendum |
| M8 FortiGate and Clear NDR connectors: read-only API polling (FortiGate REST token: IPS/DoS, antivirus, malicious web, failed VPN/admin/auth logins; Clear NDR token: Suricata alerts sev 1-2), addresses on the Integrations page (admin + fresh MFA, private IPv4, audited) applied by cs-firewall-sync to nft sets fgt_targets/ndr_targets (TCP to those pairs only), pinned certificates, own AppRoles; sources on the SOC dashboard; suppressions per source | implemented | `test_network.py` (8), console tests, ADR 0014, `phase2-m8-checks.sh` |
| M8 SentinelOne connector: Viewer service-user token, threats every minute (malicious not mitigated opens an incident), agents every 15 min into endpoints; console host https://*.sentinelone.net approved under Internet access, own Squid ACL/list for cs-s1 only; intel worker excluded | implemented | `test_network.py` (+2), ADR 0014 |
| M8 noise follow-up: known-bad addresses make one incident per asset (low when the firewall blocked every connection, high when traffic got through or an internal host connected out), earlier per-address incidents merged automatically (audited `incident.merge`); Wazuh FIM "maximum limit ... monitored" messages are agent health, untouched incidents of hidden alerts auto-closed (audited); Network Security page (`/network/summary`); incident detail in its own view | implemented | `test_network_incidents.py` (5), console tests |
| M8 SSL VPN follow-up: failed VPN logins from listed addresses = medium ("Successful logins: none seen"), a successful VPN login after failures or from a listed address is kept (level 12) and makes it high; FortiGate playbooks (VPN hardening, known-bad feed, compromise steps) on the incident page and in the AI prompt; KEV context only when its vendor or product is in the incident; Network Security detections expand to event fields and VPN countries/users/sources; user names never in titles (migration 0016) | implemented | `test_network_incidents.py` (+4), console tests |
| M8 Microsoft 365 / Entra ID (optional): read-only Graph app (client secret in OpenBao, AppRole cs-m365), cs-m365 through Squid to login.microsoftonline.com + graph.microsoft.com only after approval; security alerts, risk detections, failed sign-ins, success after failures (level 12), cloud_spray correlation; posture snapshot (MFA, Conditional Access, admins) on Identity Security; step 38 + phase2-m365-checks.sh | implemented | `test_m365.py` (5), console tests, ADR 0014 |
| Reports page: catalogue of every printable report and CSV export the user's role allows (`GET /reports`, `reports.read`), data readiness per report, last generated (from the audit log), recent report activity (everyone's with `audit.read`, otherwise own); new SOC activity report for 7/30/90 days (`/reports/activity`, printable at `/report/activity`) and incidents CSV (`/reports/incidents.csv`, period and status), both audited | tested | `test_reports.py` (7), console tests, passed in CI; deployed to VM2 on 2026-12-07 (routes and m1/m2/m8 checks passed). Scheduled email delivery blocked on the mail relay (see "Alert email") |
| AI triage in one request: risk score, analyst summary and a proposal (close as benign, close as false positive, escalate) from one call to the local model (max 1400 tokens; was 400, which cut answers off); proposals need a person (`/incidents/{id}/ai-proposal/accept` / `reject`, `incidents.write`), never for confirmed/likely/patch verdicts, scores of 50+, needs-a-person or incidents a person moved back; rejected kinds not proposed again; AI proposals queue tab; AI coverage, proposal outcomes (30 days) and latest failures on AI providers; clearer failure reasons | implemented | `test_ai.py` (5 new), console tests; migration 0026; passed in CI, merged as PR #19 |
| Scheduled AI work when the model is idle (cs-ai-worker, after incident triage; `CS_AI_AUTO_DIGEST`, default on): daily SOC briefing on the Overview (`/ai/briefing`, also on request with `ai.investigate`; unknown incident ids dropped); AI executive summary in the posture and 30-day activity reports (`/reports/ai-summary`, daily or on request); noise-tuning proposals for rules over 100 alerts/24 h (never protected, incident-level or incident-linked rules; accept needs `detections.manage` and creates a normal suppression in the person's name; rejected or kept rules not reviewed again for 30 days) | implemented | `test_ai.py` (4 new), console tests; migration 0027. Not yet run: check CI before deploying |
| OpenBao administrator recovery (step 18c, 3 custodians, one-time root token) | tested | Used on VM2 4 Dec 2026 |
| API service credentials from OpenBao (AppRole) | partial | Wazuh connector uses its own AppRole (module 2); the API still reads the PostgreSQL password from the secrets directory |
