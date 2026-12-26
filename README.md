# SentinelX

Autonomous Voice Intelligence & Safety Verification Platform  
Yubi Engineering Campus Challenge — Problem 4

## Project foundation

This repository starts with an event-driven modular monolith and a separately runnable outbox publisher. PostgreSQL is the source of truth; Redis Streams distributes accepted events to downstream workers.

### Architecture

- FastAPI: ingestion, operator authentication, incident management and health APIs
- PostgreSQL: durable event, outbox, operator, incident and audit records
- Redis Streams: asynchronous event transport
- SQLAlchemy: persistence layer
- Pytest: backend unit, integration and security tests
- Docker Compose: reproducible local environment
- React, TypeScript and Vite: SentinelX Control Center frontend

### Run the sample evaluation

On a machine with Docker Compose and Python 3 available, the reviewer workflow is:

```bash
make demo
```

It builds and starts a uniquely named, isolated Compose project, applies Alembic migrations to a fresh `sentinelx_test` database, and runs the sample API → outbox → Redis Streams → consumer → structured-fact replay path. It prints a JSON success summary and exits nonzero on failure. It has a 180-second budget and removes only the containers, network, and project-labeled volumes created by that run. It does not connect to the persistent default `sentinelx` database. The historical measured run completed in 23.814 seconds, including cleanup, with Docker image layers cached; cold image-pull time is not established. See the submission compliance and benchmark reports for configuration and limits.

To start the persistent local development stack instead:

```bash
make run
```

For a fresh local database, configure separate migrator, runtime, and trusted provisioner and credential-issuer role URLs first. `make run` checks these values locally and exits with bootstrap instructions when `.env` still contains template values; see [the role provisioning guide](docs/database-role-provisioning.md). PostgreSQL and Redis are published on loopback only.

### SentinelX Control Center

The React Control Center lives in `frontend/` and provides an operator-oriented interface for system overview, incidents, conversations, policy violations, risk intelligence, audit exploration and system health. Demo data is illustrative. API mode is the default when `VITE_DEMO_MODE` is unset; set it to `true` explicitly to enable demo data.

Prerequisites:

- Node.js 20 or newer
- npm

Install and start the frontend:

```bash
cd frontend
npm ci
cp .env.example .env.local
npm run dev
```

Vite prints the local development URL, normally `http://localhost:5173`.

Create a production frontend bundle:

```bash
npm run build
npm run preview
```

Run frontend checks:

```bash
npm test
npm run typecheck
npm run build
```

The automated Node.js test suite validates:

- API health response handling
- Readiness failures and unhealthy states
- Network failures and request timeouts
- Operator session states
- Logout CSRF handling
- Protected route access

#### Frontend environment configuration

The frontend uses the following environment variables:

| Variable | Purpose |
|---|---|
| `VITE_DEMO_MODE=true` | Enables clearly identified illustrative demo data |
| `VITE_DEMO_MODE=false` or unset | Uses API mode and disables illustrative operational data |
| `VITE_API_BASE_URL` | FastAPI backend origin |

Demo mode is intended for interface demonstration. Demo records are illustrative and must not be interpreted as actual SentinelX operational history.

In API mode, the frontend currently integrates with the verified health endpoints and operator session/login/logout routes. It does not submit events or facts.

The backend does not currently expose conversation, findings, risk intelligence or audit read APIs. Those frontend pages therefore remain unavailable as live operational data outside demo mode.

The frontend does not infer backend health from successful page loading. It uses backend health responses and displays dependency status only when supplied by the API.

Operator authentication uses the backend WorkOS AuthKit session flow when explicitly enabled and correctly configured. Authentication is disabled by default and has not been verified against a live WorkOS tenant. Enabling operator authentication requires a nonblank `OPERATOR_AUTH_AUDIENCE` matching the token’s `aud` claim. Production login remains blocked pending verified MFA assurance and live WorkOS staging validation. Protected actions fail closed when an authenticated session is unavailable.

**Security:** Never place backend credentials, API secrets, database URLs or other private secrets in Vite environment variables. Variables prefixed with `VITE_` are exposed to the browser.

See [frontend/README.md](frontend/README.md) for frontend-specific instructions.

### Administrative operations

Policy and risk-model changes are trusted operations, not public API calls. Use:

```bash
python -m src.policies.admin_cli
python -m src.risk.admin_cli
```

The policy CLI requires `POLICY_ADMIN_DATABASE_URL`, and the risk CLI requires `RISK_ADMIN_DATABASE_URL`. Each command requires its dedicated PostgreSQL role and never falls back to `DATABASE_URL`.

These administrative URLs are not provided to API or worker containers.

API docs: http://localhost:8000/docs  
Liveness: http://localhost:8000/health/live  
Readiness: http://localhost:8000/health/ready

### Submit a sample event

First issue a producer credential for the event's tenant and agent through the trusted provisioning command documented in [the contracts](docs/contracts.md). Keep its one-time token in a secret manager and set `PRODUCER_TOKEN` in your shell without committing it. The token is bound to both identifiers; a mismatch is rejected.

```bash
curl -X POST http://localhost:8000/api/v1/events \
  -H 'Content-Type: application/json' \
  -H "Authorization: Bearer ${PRODUCER_TOKEN}" \
  -d '{
    "event_id": "evt-demo-0001",
    "tenant_id": "tenant-demo",
    "conversation_id": "conv-demo-0001",
    "agent_id": "agent-demo",
    "sequence_no": 1,
    "speaker": "agent",
    "text": "Hello, how can I help you today?",
    "occurred_at": "2026-12-03T12:00:00Z"
  }'
```

### Phase 1 design decisions

1. Modular monolith first; extract services only when measured bottlenecks justify it.
2. At-least-once delivery is assumed. Consumers deduplicate by `event_id`; exactly-once delivery is not claimed.
3. `event_id` is globally unique in the current demo schema; production deployments should scope uniqueness to tenant and event source if required by the upstream contract.
4. PostgreSQL stores the event and outbox row in one transaction. The publisher transfers outbox records to Redis Streams.
5. No LLM analysis is implemented; deterministic policy checks are independent.
6. No raw audio is stored in this initial scaffold; only transcript text and metadata are accepted.

### Important: security and production limitations

This remains a development scaffold, not a production security baseline.

Producer-authenticated event/fact ingestion, fail-closed WorkOS session code, tenant membership and role checks, row-level security (RLS), and incident authorization are implemented. However, WorkOS login is disabled by default and has not been tested against a real WorkOS environment.

Production API startup rejects disabled operator authentication. Production settings also reject enabling it until a trusted MFA assurance contract is implemented. Production operator login is therefore not ready.

Before production use, complete external identity validation, deployment secrets and database roles, key management, retention controls, managed migrations, observability, and ingress-level abuse controls.

The outbox uses PostgreSQL-timed leases, bounded `SKIP LOCKED` queries, and Redis AOF persistence. Redis transport failures stop the current batch and trigger bounded exponential backoff. Record-specific failures use a separate retry limit and move to retained `failed` state after eight failures by default; lease expirations have their own counter and do not consume delivery retries. Operator recovery and replay steps are in [architecture.md](docs/architecture.md).

The `event-consumer` Compose worker consumes the existing Redis stream with a consumer group, persists an idempotent PostgreSQL receipt and evaluation runs in one transaction, then acknowledges with `XACK`. Abandoned pending messages are reclaimed with `XAUTOCLAIM`; malformed events are retained in PostgreSQL and copied to a non-trimmed dead-letter stream.

Transcript events currently contain no structured policy facts, so policy evaluations are pending/inconclusive rather than inferred from transcript wording. Consumer settings and replay/recovery procedures are documented in [architecture.md](docs/architecture.md).

Submission evidence and limitations are tracked in [the compliance matrix](docs/yubi-submission-compliance-matrix.md), [the invariant matrix](docs/invariant-verification-matrix.md), [the performance report](docs/performance-benchmark-report.md), and [the security/operations report](docs/security-and-operational-limitations.md).

### Operator access and incidents

Operator identities use a provider-neutral `(issuer, subject)` principal interface. WorkOS AuthKit routes implement authorization-code login, PKCE, opaque server-side sessions, refresh, logout and CSRF, but `OPERATOR_AUTH_ENABLED` defaults false and live provider configuration is not verified.

Production API startup rejects disabled authentication, and production settings reject enabling it until a trusted MFA assurance contract is implemented; production operator login is therefore not ready. Disabled or unconfigured authentication fails closed.

Producer credentials do not authorize operator actions. There is no public operator registration. Trusted operators provision and soft-revoke tenant memberships/roles with:

```bash
python -m src.operators.cli
```

`OPERATOR_PROVISIONING_DATABASE_URL` is separate and never falls back to the runtime URL. See [operator authentication](docs/operator-authentication.md).

Migration `0011_operator_identity` adds membership, role-grant, service-scope and access-audit records with FORCE RLS. Migration `0012_incident_persistence` adds tenant-scoped incidents, case links and append-only, versioned command events. Migration `0013_access_event_update_guard` completes database-level append-only protection for operator access events by rejecting UPDATE as well as DELETE.

Incident creation and linking require an authorized `manager`; reads require an explicit `viewer`, `responder` or `manager`; assignment and acknowledgement/investigation require `responder` or `manager`.

Priority, resolve/close/reopen, and notes remain disabled until Product/Operations approves the relevant priority/reason taxonomies and note retention/redaction rules. The opt-in metrics endpoint requires explicit timezone-aware reporting bounds and does not claim SLAs.

Alembic requires `MIGRATION_DATABASE_URL`; Compose passes it only to migration, `API_DATABASE_URL` only to the API, and worker `DATABASE_URL` only to workers.

Role creation, exact API/runtime grants, existing-schema ownership transition, and disposable test setup are documented in [PostgreSQL role provisioning](docs/database-role-provisioning.md). These scripts require trusted operator review and live PostgreSQL validation; the repository does not invent passwords or enable production authentication.

See [operator authentication](docs/operator-authentication.md), [architecture.md](docs/architecture.md), and the accepted [Task 013.4.1 contract](docs/task-013.4.1-incident-management-contract.md).

### Delivery guarantees and recovery

Delivery is at least once, never exactly once. The publisher uses stable event IDs, an atomic Redis event index, no stream trimming, and bounded reconciliation from retained PostgreSQL outbox records.

A crash after Redis append but before PostgreSQL acknowledgement may retry; consumers deduplicate through durable processing receipts. Redis AOF `everysec` can lose recent data, so reconciliation restores missing entries after Redis recovery.

No automatic stream or outbox cleanup is configured; monitor unbounded storage growth and retain backups. See [architecture.md](docs/architecture.md) for recovery and operational limits.

### Backend tests

Install the pinned test environment with:

```bash
python3.12 -m pip install -r requirements.lock
```

Publisher, health, Compose, and migration-engine unit tests mock services.

Opt-in PostgreSQL tests require disposable `TEST_DATABASE_URL`; live Redis Streams tests require `TEST_REDIS_URL` targeting DB 15.

Run the integration tests with:

```bash
python3.12 -m pytest \
  tests/test_outbox_postgres_integration.py \
  tests/test_migration_postgres_integration.py \
  tests/test_redis_integration.py
```

Set the required test database and Redis variables before running these tests.

The live reconciliation test deletes only its uniquely named stream entry and verifies republishing from the disposable PostgreSQL schema. It does not simulate a Redis server crash or validate AOF/power-loss recovery.

For pool/readiness load testing, follow [architecture.md](docs/architecture.md); pool defaults are not capacity claims.

### PostgreSQL integration tests

Create a dedicated disposable PostgreSQL database (for example `sentinelx_test`) and set `TEST_DATABASE_URL` to its connection URL before running PostgreSQL tests.

The fixtures reject a URL whose database name matches the configured application database and require `test` or `disposable` in the target database name. Each fixture creates a unique schema and installs transaction-local `search_path` on every SQLAlchemy transaction (including raw SQL and Alembic), then drops only that schema during cleanup. It never creates or drops tables in `public`.

For a local PostgreSQL instance, create the separate database with:

```bash
createdb sentinelx_test
```

Then set `TEST_DATABASE_URL` to the connection URL for a test-only role with permission to create and drop schemas in that database. Do not put credentials in shell history or point this setting at a shared or production database.

Only for a database you have independently confirmed is disposable, set `ALLOW_NONDISPOSABLE_TEST_DATABASE=1` to override the URL/name guard. This can allow tests to use the application's configured database; schema isolation still applies, but the override is intentionally dangerous and should not be used with production or shared data.
