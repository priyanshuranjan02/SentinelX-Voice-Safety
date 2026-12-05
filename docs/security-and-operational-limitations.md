# Security and Operational Limitations

## Verified in the isolated development/test environment

- Producer credentials are scoped to tenant and agent. Tokens are one-time displayed, stored as peppered HMAC-SHA-256 digests, and can be revoked/rotated. Authenticated claims remain producer assertions, not verified facts.
- Operator token verification is provider-neutral and fail-closed. With no configured verifier, missing credentials are rejected and a presented token cannot authorize an incident action. No issuer/subject submitted by a caller is trusted as an identity.
- Tenant role and RLS behavior is tested using a disposable PostgreSQL schema and a test-only non-owner role without superuser or `BYPASSRLS`. FORCE RLS and explicit tenant predicates/composite references are exercised in live PostgreSQL tests.
- Append-only guarantees are installed by Alembic migrations, not by ORM `Base.metadata.create_all()`.
- Integration tests require `TEST_DATABASE_URL` to identify the explicit disposable `sentinelx_test` database. Each test operates through a unique temporary schema with transaction-local `search_path` and drops only that schema. Redis integration tests target DB 15 and use test-specific stream keys.
- The one-command sample creates a unique Compose project and test database, directs all application workers—including `risk-projector`—to `sentinelx_test`, checks that database in the health probe, and cleans only resources carrying that unique Compose project label.
- The public repository audit excluded `.sf/`, an externally generated org metadata directory, from content inspection. It remains present and untouched in the worktree. No credential value was printed as part of this review.
- `gitleaks` is not installed. A bounded scan of inspected repository paths for common cloud-key, GitHub-token, API-key, private-key and bearer-token patterns found no matches; `.sf/` and local `.env` were excluded from reading. `.sf/` is now ignored to reduce accidental staging risk.

## Not verified for deployment

- No live OIDC/OAuth identity provider is selected. Provider, issuer, audience, subject claim, JWKS/trust roots, key rotation and outage policy require security approval and live verification.
- Compose still uses a shared local DB credential for migration and runtime. Production deployment must create distinct least-privilege migrator and runtime roles, configure secrets outside the repository, and repeat RLS/ownership checks using the actual runtime role.
- Local `.env.example` contains development-only credentials. Do not deploy these values.
- No independent production audit, external penetration test, rate-limit test, data-retention approval, transcript deletion process, encryption/key-management review, or load validation under production network/storage conditions has been performed here.
- Redis AOF is configured in Compose, but this review does not claim power-loss durability or verify AOF recovery by crashing/restarting a dedicated Redis host.
- Test-only RLS roles and generated identities are scoped to disposable schemas/databases. Production role/grant deployment remains pending.

## Fail-closed product/operations gates

Priority taxonomies, resolve/close/reopen reasons, note size/retention/redaction rules, SLAs, automatic incident creation/routing, and live identity configuration remain unset. Dependent operations remain unavailable or rejected. Candidate identity and deadline details were supplied for this review and recorded in `SUBMISSION.md`; the official competition source and independent review approval are not asserted as verified.

## Data and error handling

Canonical transcript text is stored in PostgreSQL and is carried through the outbox/Redis event stream. Structured facts and findings retain evidence references and hashes rather than copying transcript content. Outbox published/failed records and evaluation history are retained by default. Operators should restrict access to database and Redis persistence volumes and define retention/deletion policy before production use. API error responses are intended to avoid cross-tenant existence disclosure; this is covered only in isolated tests, not by an external security assessment.

## Operations

Publisher/consumer and projectors stop accepting new work on shutdown signals, finish current operations within configured bounds where possible, and leave unacknowledged or uncommitted work recoverable through leases/Redis pending-entry reclaim. Outbox transport is at-least-once: XADD followed by failed acknowledgement can lead to duplicate entries. Consumers must deduplicate by stable event ID. Failed outbox, consumer dead-letter, and projection-job records require operator review and explicit retry/replay. Published/failed rows must not be silently deleted.
