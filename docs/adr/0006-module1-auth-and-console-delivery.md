# ADR 0006: Module 1 sign-in, sessions, audit chain and console delivery
Status: Proposed (4 Dec 2026)
Context: Phase 2 starts with the foundation module. The design (section 17) requires mandatory MFA, deny-by-default
RBAC with seven roles, an append-only hash-chained audit log, and SSO as an option. VM2 has one PostgreSQL, Valkey and
NGINX from phase 1; OpenBao AppRole integration is not wired yet.
Decision:
- Local accounts with Argon2id and mandatory TOTP first; OIDC (Entra ID) is added later as an option, not a dependency.
- Server-side sessions in PostgreSQL (`core.sessions`), opaque tokens in a Secure/HttpOnly/SameSite=Strict cookie, only
  an HMAC of the token stored, token rotated when MFA succeeds. A custom `X-CS-Request` header is required on every
  write as a second CSRF guard. Valkey is not needed for 100-200 users and can take sessions later without API changes.
- Roles and permissions are defined in code (`backend/cybersentinel/rbac.py`), synced into `core.roles` /
  `core.permissions` at start-up, and enforced by a FastAPI dependency on every route; a test fails the build if a
  route has no guard.
- Audit rows are hash-chained (SHA-256 over the previous hash and the row's canonical JSON) under a transaction
  advisory lock; triggers refuse UPDATE, DELETE and TRUNCATE. Each audit row commits in the same transaction as the
  change it describes.
- TOTP seeds are encrypted with AES-GCM (key derived from the API secret key, user id as associated data).
- The console is a static React build served by the existing NGINX from `/opt/cybersentinel/console`; there is no
  Node process in production. The API is one container (`cs-api`) on `cs_app` + `cs_data`, read-only root, non-root.
Consequences: No new infrastructure services. The application role (`cs_app`) owns the audit table, so a superuser or
the owner could disable the triggers; the hash chain makes that detectable, and moving the audit table to a separate
owner role is planned with OpenBao database credentials (module 2). Losing the API secret key invalidates all MFA
enrolments and sessions; it is covered by the existing secrets backup.
