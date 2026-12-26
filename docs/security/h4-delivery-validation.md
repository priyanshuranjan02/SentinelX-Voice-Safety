# H4 Delivery Reliability — Disposable Integration Evidence

## Status and evidence boundary

**Disposable integration evidence: PASS for the listed test selections.**
**Production approval: NOT ESTABLISHED.** The results below were supplied as
completed disposable-environment runs. The supplied terminal summary did not
include literal shell transcripts or execution dates, so neither is asserted
here. The commands shown are reproducible test selections, not a claim about
the exact historical shell flags.

All PostgreSQL-backed test paths require `TEST_DATABASE_URL` to identify the
disposable `sentinelx_test` database. The fixtures create a UUID-named schema,
use that schema for application operations, and remove only the schema created
by the test. The event-consumer, outbox/PostgreSQL and shared-Redis test paths
also use `TEST_REDIS_URL` targeting the dedicated H4 Redis endpoint on
`127.0.0.1:56380`, logical DB 15, with test-specific stream/group keys. The
RDB restore test is different: it starts a separate local `redis-server` on a
loopback ephemeral port, selects DB 15, and uses a test-owned temporary
persistence directory. It does not use the shared H4 Redis process.

## Results supplied for this report

| Coverage | Reproducible selection | Result | Boundary |
|---|---|---:|---|
| Consumer integration suite, including consumer SIGKILL recovery | `.venv/bin/python -B -m pytest tests/test_event_consumer.py -v` | 31 passed; no failures reported | Disposable PostgreSQL schema and dedicated H4 Redis DB 15 |
| Outbox/PostgreSQL integration suite, including publisher SIGKILL and RDB restore | `.venv/bin/python -B -m pytest tests/test_outbox_postgres_integration.py -v` | 10 passed; no failures reported | Disposable PostgreSQL schema and dedicated H4 Redis DB 15 for shared-service cases; RDB test uses its own Redis process |
| Focused older-snapshot restoration | `.venv/bin/python -B -m pytest tests/test_outbox_postgres_integration.py -k rdb_snapshot_restore_reconciles_disposable_postgres_delivery_state -v` | 1 passed | Disposable PostgreSQL schema and private local RDB-only Redis process |
| Redis integration suite | `.venv/bin/python -B -m pytest tests/test_redis_integration.py -v` | 1 passed, 0 failed, 0 skipped | Actual dedicated H4 Redis DB 15; the supplied verbose output confirmed this test ran |

These test selections overlap: the focused RDB test is included in the
10-test outbox/PostgreSQL suite. Counts must not be added together.

## What the runs exercise

- **PostgreSQL integration:** outbox lease/claim state, consumer receipts,
  evaluation history and dead-letter records use real PostgreSQL transactions
  in disposable schemas.
- **Redis integration:** shared-service cases use the dedicated disposable H4
  Redis endpoint on DB 15. They use unique keys and do not flush the database.
- **Consumer SIGKILL:** the consumer integration test stops a child after its
  PostgreSQL commit and before `XACK`; it verifies the delivery remains
  recoverable and repeated processing does not add another receipt/evaluation.
- **Publisher SIGKILL:** the outbox integration test stops a child after Redis
  `XADD` and before PostgreSQL outbox acknowledgement; it verifies lease
  recovery and at-least-once republishing with idempotent consumer processing.
- **RDB snapshot/restore:** the focused test makes an older RDB snapshot in a
  private test directory, writes newer stream/index/group/DLQ state, restores
  the older snapshot into the test-owned Redis process, and runs production
  reconciliation and consumer code. It checks reconstruction of eligible
  canonical deliveries, preservation of PostgreSQL receipt/evaluation and
  dead-letter history, suppression of matching terminal evidence, and stable
  repeated reconciliation. Its policy fixture persists `pending_evidence`
  evaluations; it validates durable evaluation history and duplicate
  suppression, not a completed successful policy outcome.

The RDB test validates **RDB snapshot restoration only**. It does not validate
the production Redis configuration's AOF (`appendonly yes`,
`appendfsync everysec`) backup or restore procedure. No test establishes
lossless or exactly-once delivery. The contract remains **at-least-once**.

## Remaining production prerequisites

- Define, protect and rehearse a production-equivalent Redis AOF backup and
  restore procedure, including version/compatibility, retention, encryption,
  integrity checks and recovery-point expectations.
- Validate recovery against a production-equivalent Redis deployment and
  PostgreSQL configuration without using this disposable RDB test as a proxy.
- Configure external alert delivery and verify alerts for persistence failure,
  stale pending work, dead letters, reconciliation failures and outbox age.
- Validate the operator response/runbook, escalation ownership and recovery
  decisions in a production-like exercise.
- Preserve PostgreSQL outbox, receipt, evaluation and dead-letter evidence
  according to approved retention and recovery policy.

No production database, Redis service, backup, deployment or infrastructure was
validated by the results recorded here.
