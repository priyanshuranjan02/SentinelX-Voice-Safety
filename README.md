# SentinelX

**Autonomous Voice Intelligence & Safety Verification Platform**  
**Yubi Engineering Campus Challenge · Problem 4 — AI Voice Agent Safety & Invariant Verification**

SentinelX is an event-driven validation framework for auditing autonomous voice-agent conversations against explicit safety policies. It ingests conversation events and separately authenticated structured facts, evaluates supported invariants deterministically, and preserves findings and operational review history with tenant-scoped persistence.

The challenge describes a target workload of 100,000 calls per day. SentinelX is a tested prototype; that production-scale capacity has **not** been demonstrated.

---

## What SentinelX Does

- **Durable event ingestion:** Stores each accepted event and its outbox record in one PostgreSQL transaction.
- **Reliable asynchronous processing:** Uses Redis Streams with at-least-once delivery, consumer groups, pending-message recovery, and dead-letter handling.
- **Deterministic policy evaluation:** Evaluates registered rules from structured evidence rather than inferring policy facts from transcript wording.
- **Trusted fact ingestion:** Accepts separately authenticated, tenant- and agent-scoped facts with evidence references and integrity checks.
- **Finding management:** Persists immutable finding occurrences and correlated case projections.
- **Explainable risk prioritization:** Supports versioned, approval-gated scoring models and records model/approval provenance.
- **Incident management foundation:** Provides tenant-scoped incidents, case links, authorization contracts, optimistic concurrency, and append-only command history. Some operations remain gated pending approved operational policies.

## Architecture

```mermaid
flowchart LR
    A[Voice Agent / Producer] --> B[FastAPI Ingestion]
    B --> C[(PostgreSQL)]
    C --> D[Outbox Publisher]
    D --> E[(Redis Streams)]
    E --> F[Event Consumer]
    F --> C
    G[Authenticated Structured Facts] --> H[Fact Ingestion]
    H --> C
    C --> I[Deterministic Policy Evaluation]
    I --> J[Finding Projector]
    J --> C
    C --> K[Risk Projector]
    K --> C
    C --> L[Operator APIs / Incident Records]
```

PostgreSQL is the system of record. Redis Streams is the transport layer, not the authoritative store. The application is a modular monolith with separately runnable workers; services should only be split when measurements justify the additional operational complexity.

### Technology Stack

| Layer | Technology | Responsibility |
|---|---|---|
| API | FastAPI | Event, fact, health, and operator endpoints |
| Persistence | PostgreSQL, SQLAlchemy | Durable records, transactions, constraints, projections |
| Schema evolution | Alembic | Ordered, versioned database migrations |
| Event transport | Redis Streams | Consumer groups, pending recovery, dead-letter transport |
| Workers | Python | Outbox publishing, event consumption, finding and risk projection |
| Verification | Pytest | Unit, integration, concurrency, invariant, and failure-injection tests |
| Runtime | Docker Compose | Local services and isolated evaluation workflow |

## Run the Reviewer Demo

**Prerequisites:** Docker with the Compose plugin, Python 3.12, and `make`.

From the repository root:

```bash
make demo
```

This one-command sample evaluation creates a uniquely named, isolated Compose project, applies Alembic migrations to a fresh `sentinelx_test` database, and exercises the sample API → outbox → Redis Streams → consumer → structured-fact replay path.

It prints a JSON result and exits nonzero on failure. The workflow has a 180-second budget and removes only resources labelled for that demo run; it does not use the persistent default `sentinelx` database.

**Recorded result:** 23.814 seconds including cleanup on the measured local Docker host, with image layers cached. A clean-host image pull and cold-cache setup time have not been established.

## Run the Persistent Development Stack

For local development rather than the isolated reviewer demo:

```bash
make run
```

Once running:

- API documentation: http://localhost:8000/docs
- Liveness: http://localhost:8000/health/live
- Readiness: http://localhost:8000/health/ready

### Submit a Sample Event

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

This example demonstrates event ingestion. A transcript event alone is not treated as proof that a policy condition occurred; policy evaluation depends on supported structured facts and their evidence.

## Safety and Delivery Invariants

- **At-least-once delivery:** A publisher may deliver an event more than once. Consumers deduplicate using durable event receipts; exactly-once delivery is not claimed.
- **Atomic event/outbox write:** The accepted event and its outbox record are committed together in PostgreSQL.
- **Commit before acknowledgement:** The consumer persists its receipt and evaluation result before acknowledging the Redis message.
- **Recoverable pending work:** Abandoned pending messages can be reclaimed; malformed messages are retained and routed to dead-letter handling.
- **Deterministic evaluation:** Supported policy outcomes are based on explicit structured evidence, not LLM interpretation of transcript text.
- **Tenant-scoped persistence:** Tenant relationships, evidence scope, and database constraints are validated at persistence boundaries.
- **Evidence integrity:** Finding evidence references are validated; transcript text is not copied into finding records.
- **Auditable changes:** Findings and risk snapshots retain history; incident commands use version checks and append-only events.

Tests target sequence gaps, duplicate delivery, invalid or conflicting evidence, tenant isolation, concurrent writes, replay, database/Redis outages, pending recovery, malformed messages, and worker shutdown/restart.

## Tests and Verification

Install the pinned Python environment:

```bash
python3.12 -m pip install -r requirements.lock
```

Run the test suite:

```bash
python3.12 -m pytest
```

The recorded final verification on the submission tree was **237 passed, 0 failed, 0 skipped**.

PostgreSQL and Redis integration tests require disposable services and explicit `TEST_DATABASE_URL` and `TEST_REDIS_URL` settings. PostgreSQL fixtures enforce a disposable test database name and isolate tests in unique schemas; never point test settings at shared or production data.

Focused live integration tests:

```bash
python3.12 -m pytest \
  tests/test_outbox_postgres_integration.py \
  tests/test_migration_postgres_integration.py \
  tests/test_redis_integration.py
```

Use a dedicated disposable database such as `sentinelx_test`. Fixtures reject the configured application database and drop only their isolated test schemas. The optional `ALLOW_NONDISPOSABLE_TEST_DATABASE=1` override is intentionally dangerous and should never be used with production or shared data.

## Performance Snapshot

These are short, local synthetic measurements, not production capacity guarantees:

| Profile | Measured throughput | HTTP latency p50 / p95 / p99 |
|---|---:|---:|
| Baseline | 4.693 unique events/s | 9.42 / 23.46 / 27.94 ms |
| 5× burst | 22.952 processed events/s | 5.34 / 16.39 / 33.10 ms |
| 60-second sustained | 4.636 events/s | See benchmark report |
| Duplicate delivery | 4.590 effective events/s | See benchmark report |

The profiles reported zero rejected requests. The 60-second run is short and uses synthetic payloads. **100,000 calls/day has not been demonstrated.**

At approximately 10× the measured sustained event rate, likely bottlenecks to investigate include PostgreSQL pool/transaction saturation, hot-conversation projection locks, and publisher/consumer batch and polling limits. These are hypotheses for further measurement, not observed 10× failures.

See the [performance benchmark report](docs/performance-benchmark-report.md) for environment assumptions, workload parameters, resource measurements, and failure-injection results.

## Security and Known Limitations

SentinelX is a prototype, not a production security baseline.

- Producer credentials are scoped to tenant and agent. They do not grant operator access.
- Operator identity uses a provider-neutral principal interface, but no live OIDC/token verifier is configured. Protected operator requests fail closed until an approved verifier is installed.
- RLS and tenant-safe database relationships are implemented and tested with separate temporary roles. The default Compose deployment has not been converted to a production-separated migration-owner/runtime-role arrangement.
- Production deployment still requires approved identity-provider configuration, database-role separation, secrets/key management, encryption, retention and redaction policies, observability, rate limiting, and operational runbooks.
- Risk scoring remains approval-gated; no production risk-model parameters are seeded.
- Incident priority, resolution/reopening policy, note retention/redaction, and SLAs remain gated pending Product/Operations decisions.
- Raw audio is not ingested or stored by this prototype; the event API accepts transcript text and metadata.

Do not deploy development defaults in `.env.example` to production.

## Repository Structure

```text
.
├── README.md
├── SUBMISSION.md
├── AI_ASSISTANCE_AUDIT_LOG.md
├── Dockerfile
├── docker-compose.yml
├── Makefile
├── alembic.ini
├── migrations/
│   └── alembic/versions/       # authoritative schema history (0001–0012)
├── src/
│   ├── api/                    # HTTP routes
│   ├── facts/                  # trusted fact ingestion
│   ├── findings/               # finding persistence/projection
│   ├── incidents/              # incident management
│   ├── operators/              # operator identity and authorization
│   ├── policies/               # deterministic evaluation and replay
│   ├── risk/                   # risk scoring and projection
│   └── workers/                # asynchronous workers
├── tests/
└── docs/
    ├── architecture.md
    ├── contracts.md
    ├── invariant-verification-matrix.md
    ├── performance-benchmark-report.md
    └── security-and-operational-limitations.md
```

Alembic migrations `0001`–`0012` are the authoritative schema evolution path. The SQL file under `docs/archive/` is historical reference material only.

## Further Documentation

- [Technical submission](SUBMISSION.md)
- [Architecture and recovery procedures](docs/architecture.md)
- [System contracts](docs/contracts.md)
- [Invariant verification matrix](docs/invariant-verification-matrix.md)
- [Performance benchmark report](docs/performance-benchmark-report.md)
- [Security and operational limitations](docs/security-and-operational-limitations.md)
- [Yubi submission compliance matrix](docs/yubi-submission-compliance-matrix.md)
- [AI assistance audit log](AI_ASSISTANCE_AUDIT_LOG.md)
