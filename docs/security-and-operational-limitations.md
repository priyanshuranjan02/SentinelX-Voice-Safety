# Security and Operational Limitations

## Verified in the isolated development/test environment

- Producer credentials are scoped to tenant and agent. Tokens are one-time displayed, stored as peppered HMAC-SHA-256 digests, and can be revoked/rotated. Authenticated claims remain producer assertions, not verified facts.
- Operator identity remains provider-neutral at the authorization boundary. WorkOS AuthKit session routes are implemented but disabled by default; with authentication disabled or without a valid configured session/verifier, protected operator actions fail closed. No issuer/subject submitted by a caller is trusted as an identity.
- Tenant role and RLS behavior is tested using a disposable PostgreSQL schema and a test-only non-owner role without superuser or `BYPASSRLS`. FORCE RLS and explicit tenant predicates/composite references are exercised in live PostgreSQL tests.
- Append-only guarantees are installed by Alembic migrations, not by ORM `Base.metadata.create_all()`.
- Runtime-role startup and request-time authorization checks share an explicit protected inventory for operator authorization/session and incident tables. Startup also checks a distinct migrator-owned inventory for trigger-protected history tables. Checks are enabled by default; only local development can disable them with an explicit opt-out.
- Browser CORS uses exact configured origins and credentials only for those explicit origins. Empty configuration denies cross-origin access; wildcards are rejected.
- Local Compose publishes PostgreSQL and Redis only on loopback and requires a locally supplied administrator password. Service-to-service Compose networking remains available.
- Migration `0013_access_event_update_guard` adds database-level UPDATE protection for operator access events; migration `0011` already rejects DELETE.
- Integration tests require `TEST_DATABASE_URL` to identify the explicit disposable `sentinelx_test` database. Each test operates through a unique temporary schema with transaction-local `search_path` and drops only that schema. Redis integration tests target DB 15 and use test-specific stream keys.
- Event ingestion requires the existing peppered-HMAC producer credential, validates its tenant and agent scope before persistence, and applies Redis-backed per-source fixed-window limits. If Redis rate-limit storage is unavailable, ingestion fails closed. Deployments behind proxies must configure an ingress-level IP limit because forwarded client-IP headers are intentionally not trusted.
- Operator sessions use WorkOS AuthKit authorization-code login, PKCE, reservable Redis state bound to a short-lived HttpOnly browser cookie, opaque session cookies, encrypted server-side token storage, refresh rotation, idle/absolute expiry, local logout invalidation, and CSRF cookie/header plus exact Origin checks. Production API startup fails closed while authentication is disabled, and production settings reject enabled authentication until a trusted MFA assurance claim contract is approved and implemented. No live WorkOS account configuration or external integration test was performed.
- Local Compose binds API, PostgreSQL, and Redis ports to loopback. Public deployments require an independently reviewed HTTPS reverse proxy or private ingress. The API uses `sentinelx_api`, workers use `sentinelx_runtime`, and trusted provisioning, credential, policy, and risk CLIs use separate roles. The role scripts remain deployment templates until verified against the target database.
- The one-command sample creates a unique Compose project and test database, directs all application workers—including `risk-projector`—to `sentinelx_test`, checks that database in the health probe, and cleans only resources carrying that unique Compose project label.
- The public repository audit excluded `.sf/`, an externally generated org metadata directory, from content inspection. It remains present and untouched in the worktree. No credential value was printed as part of this review.
- `gitleaks` is not installed. A bounded scan of inspected repository paths for common cloud-key, GitHub-token, API-key, private-key and bearer-token patterns found no matches; `.sf/` and local `.env` were excluded from reading. `.sf/` is now ignored to reduce accidental staging risk.

## Not verified for deployment

- WorkOS AuthKit is selected. Enabling operator authentication requires a nonblank `OPERATOR_AUTH_AUDIENCE` matching the token’s `aud` claim. Production login remains blocked pending verified MFA assurance and live WorkOS staging validation. Verify issuer, subject, JWKS trust roots, key rotation and outage handling in staging.
- Local Compose uses an administrator only to initialize its PostgreSQL container; migration, API, worker runtime, and trusted provisioning use distinct role URLs. Deployment must provision roles using an approved secret manager and repeat RLS/ownership checks using the actual runtime role.
- `.env.example` contains placeholders only. Do not deploy placeholder values.
- No independent production audit, external penetration test, rate-limit test, data-retention approval, transcript deletion process, encryption/key-management review, or load validation under production network/storage conditions has been performed here.
- H4 disposable integration evidence is recorded in [the H4 delivery validation report](security/h4-delivery-validation.md): the full consumer suite reported 31 passed, the full outbox/PostgreSQL suite reported 10 passed, the focused RDB snapshot/restore test reported 1 passed, and the Redis integration suite reported 1 passed with no skips. Consumer/outbox shared-service tests used disposable `sentinelx_test` schemas and the dedicated Redis DB 15; the RDB test used a separate local Redis process and private temporary persistence directory. The RDB result does not validate the production AOF backup/restore procedure. Delivery remains at least once, not exactly once or lossless. Production-equivalent AOF backup/restore, external alert delivery, operator-response/runbook validation and production-equivalent recovery checks remain outstanding.
- Test-only RLS roles and generated identities are scoped to disposable schemas/databases. Production role/grant deployment remains pending.

## Fail-closed product/operations gates

Priority taxonomies, resolve/close/reopen reasons, note size/retention/redaction rules, SLAs, automatic incident creation/routing, and live identity configuration remain unset. Dependent operations remain unavailable or rejected. Candidate identity and deadline details were supplied for this review and recorded in `SUBMISSION.md`; the official competition source and independent review approval are not asserted as verified.

## Data and error handling

Canonical transcript text is stored in PostgreSQL and is carried through the outbox/Redis event stream. Structured facts and findings retain evidence references and hashes rather than copying transcript content. Outbox published/failed records and evaluation history are retained by default. Operators should restrict access to database and Redis persistence volumes and define retention/deletion policy before production use. API error responses are intended to avoid cross-tenant existence disclosure; this is covered only in isolated tests, not by an external security assessment.

## Operations

Publisher/consumer and projectors stop accepting new work on shutdown signals, finish current operations within configured bounds where possible, and leave unacknowledged or uncommitted work recoverable through leases/Redis pending-entry reclaim. Outbox transport is at-least-once: XADD followed by failed acknowledgement can lead to duplicate entries. Consumers must deduplicate by stable event ID. Failed outbox, consumer dead-letter, and projection-job records require operator review and explicit retry/replay. Published/failed rows must not be silently deleted.
