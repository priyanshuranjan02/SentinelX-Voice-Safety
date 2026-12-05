# SentinelX

Autonomous Voice Intelligence & Safety Verification Platform  
Yubi Engineering Campus Challenge — Problem 4

## Phase 1 foundation

This repository starts with an event-driven modular monolith and a separately runnable outbox publisher. PostgreSQL is the source of truth; Redis Streams distributes accepted events to downstream workers.

### Architecture
- FastAPI: ingestion and health APIs
- PostgreSQL: durable event and outbox records
- Redis Streams: asynchronous event transport
- SQLAlchemy: persistence layer
- Pytest: unit and API tests
- Docker Compose: reproducible local environment

### Run the sample evaluation

On a machine with Docker Compose and Python 3 available, the reviewer workflow is:

```bash
make demo
```

It builds and starts a uniquely named, isolated Compose project, applies Alembic
migrations to a fresh `sentinelx_test` database, and runs the sample API → outbox →
Redis Streams → consumer → structured-fact replay path. It prints a JSON success
summary and exits nonzero on failure. It has a 180-second budget and removes only
the containers, network, and project-labeled volumes created by that run. It does
not connect to the persistent default `sentinelx` database. The final measured
run completed in 23.814 seconds, including cleanup, with Docker image layers cached; cold image-pull
time is not established. See the submission compliance and benchmark reports for
configuration and limits.

To start the persistent local development stack instead:

```bash
make run
```

API docs: http://localhost:8000/docs  
Liveness: http://localhost:8000/health/live  
Readiness: http://localhost:8000/health/ready

### Submit a sample event
```bash
curl -X POST http://localhost:8000/api/v1/events \
  -H 'Content-Type: application/json' \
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

### Important
This is a development scaffold, not a production security baseline. Before production use, add authentication, tenant authorization, encryption/key management, retention controls, managed migrations, observability, and rate limiting.

The outbox uses PostgreSQL-timed leases, bounded `SKIP LOCKED` queries, and Redis AOF persistence. Redis transport failures stop the current batch and trigger bounded exponential backoff. Record-specific failures use a separate retry limit and move to retained `failed` state after eight failures by default; lease expirations have their own counter and do not consume delivery retries. Operator recovery and replay steps are in [architecture.md](docs/architecture.md).

The `event-consumer` Compose worker consumes the existing Redis stream with a consumer group, persists an idempotent PostgreSQL receipt and evaluation runs in one transaction, then acknowledges with `XACK`. Abandoned pending messages are reclaimed with `XAUTOCLAIM`; malformed events are retained in PostgreSQL and copied to a bounded dead-letter stream. Transcript events currently contain no structured policy facts, so policy evaluations are pending/inconclusive rather than inferred from transcript wording. Consumer settings and replay/recovery procedures are documented in [architecture.md](docs/architecture.md).

Submission evidence and limitations are tracked in [the compliance matrix](docs/yubi-submission-compliance-matrix.md), [the invariant matrix](docs/invariant-verification-matrix.md), [the performance report](docs/performance-benchmark-report.md), and [the security/operations report](docs/security-and-operational-limitations.md).

### Operator access and incidents

Operator identities use a provider-neutral `(issuer, subject)` principal interface. No live identity provider is configured; protected requests fail closed (`401` without credentials, `503` when a token is presented but no verifier is configured) until an approved verifier is installed. Producer credentials do not authorize operator actions. There is no public registration. Trusted operators may provision and soft-revoke explicit tenant memberships/roles with `python -m src.operators.cli`; the separate `OPERATOR_PROVISIONING_DATABASE_URL` is optional and intentionally has no fallback to the runtime database URL. Supply actor label and change reference from the trusted operations process.

Migration `0011_operator_identity` adds membership, role-grant, service-scope and access-audit records with FORCE RLS. Migration `0012_incident_persistence` adds tenant-scoped incidents, case links and append-only, versioned command events. Incident creation and linking require an authorized `manager`; reads require an explicit `viewer`, `responder` or `manager`; assignment and acknowledgement/investigation require `responder` or `manager`. Priority, resolve/close/reopen, and notes remain disabled until Product/Operations approves the relevant priority/reason taxonomies and note retention/redaction rules. The opt-in metrics endpoint requires explicit timezone-aware reporting bounds and does not claim SLAs. Production use also requires a non-owner, non-superuser, non-BYPASSRLS runtime database role; Compose credentials have not been changed. See [architecture.md](docs/architecture.md) and the accepted [Task 013.4.1 contract](docs/task-013.4.1-incident-management-contract.md).

Delivery is at least once. A crash after Redis `XADD` and before PostgreSQL acknowledgement can publish a duplicate, so consumers must deduplicate by `event_id`. SIGTERM and SIGINT stop new claims, finish the current bounded operation, release remaining claims when possible, and close Redis/database resources. Any unfinished claims recover through lease expiry. Compose runs Alembic before the API and publisher start. Alembic is the only supported schema migration mechanism; the old SQL file is archived for historical reference only. For external deployments, stop old processes, back up PostgreSQL, run `alembic upgrade head` using the new image/environment, then start the updated version. Published and failed outbox records are retained by default; Redis Streams is approximately trimmed at one million entries, so size its cap above expected consumer lag. See [architecture.md](docs/architecture.md) for outbox replay and load-test procedures.

Install the pinned test environment with `python3.12 -m pip install -r requirements.lock`. Publisher, health, Compose, and migration-engine unit tests mock services. Opt-in PostgreSQL tests require a disposable `TEST_DATABASE_URL`; live Redis Streams tests require a disposable `TEST_REDIS_URL`. Run `python3.12 -m pytest tests/test_outbox_postgres_integration.py tests/test_migration_postgres_integration.py tests/test_redis_integration.py` with those variables set. The live Redis test verifies `XADD`/`MAXLEN`; validating AOF recovery requires restarting a dedicated Redis instance configured with AOF. For pool/readiness load testing, follow the procedure in [architecture.md](docs/architecture.md); pool defaults are starting settings, not capacity claims.

### PostgreSQL integration tests

Create a dedicated disposable PostgreSQL database (for example `sentinelx_test`) and set `TEST_DATABASE_URL` to its connection URL before running PostgreSQL tests. The fixtures reject a URL whose database name matches the configured application database and require `test` or `disposable` in the target database name. Each fixture creates a unique schema and installs transaction-local `search_path` on every SQLAlchemy transaction (including raw SQL and Alembic), then drops only that schema during cleanup. It never creates or drops tables in `public`.

For a local PostgreSQL instance, create the separate database with `createdb sentinelx_test`, then set a URL such as `TEST_DATABASE_URL=postgresql+psycopg://sentinelx:local-only-password@localhost:5432/sentinelx_test`. Use credentials with permission to create and drop schemas in that test database. Do not point this setting at a shared or production database.

Only for a database you have independently confirmed is disposable, set `ALLOW_NONDISPOSABLE_TEST_DATABASE=1` to override the URL/name guard. This can allow tests to use the application's configured database; schema isolation still applies, but the override is intentionally dangerous and should not be used with production or shared data.
