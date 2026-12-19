# Task 012 failure-injection runbook

The `scripts.task012.failure_injection` runner exercises only the dedicated Compose project `sentinelx-task012`. Its preflight checks the merged Compose `MIGRATION_DATABASE_URL`, runtime URLs, and Task 012 API, Redis, API-role, runtime, credential-issuer, and policy-admin URLs before it stops any service. Every database URL must use its expected PostgreSQL role, the same local `sentinelx_test` database, and an explicit `TASK012_DISPOSABLE_TARGET=sentinelx_test` acknowledgement. Host execution accepts only loopback API/Redis endpoints on `TASK012_API_PORT`/`TASK012_REDIS_PORT` (defaults 58000/56379); Compose execution accepts only the internal `api:8000` and `redis:6379` endpoints. Redis must use DB 15. These hostname and port checks cannot identify an SSH tunnel or other port-forward behind a loopback address. Before destructive failure-injection runs, independently verify the API, Redis, database, Compose project, and volume identities. The acknowledgement and URL checks do not prove that a local volume is disposable. The runner never calls `down -v` or removes persistent data.

Run `docker compose ... up --build -d` as described in [benchmark-plan.md](benchmark-plan.md), then invoke:

```sh
TASK012_DISPOSABLE_TARGET=sentinelx_test \
TASK012_API_URL=http://127.0.0.1:58000 \
TASK012_DATABASE_URL=${TASK012_DATABASE_URL:?Set runtime-role URL for sentinelx_test} \
TASK012_API_DATABASE_URL=${TASK012_API_DATABASE_URL:?Set API-role URL for sentinelx_test} \
TASK012_POLICY_ADMIN_DATABASE_URL=${TASK012_POLICY_ADMIN_DATABASE_URL:?Set policy-admin URL for sentinelx_test} \
TASK012_CREDENTIAL_ISSUER_DATABASE_URL=${TASK012_CREDENTIAL_ISSUER_DATABASE_URL:?Set issuer URL for sentinelx_test} \
TASK012_CREDENTIAL_PEPPER=${TASK012_CREDENTIAL_PEPPER:?Set a unique test-only 256-bit hex pepper} \
TASK012_REDIS_URL=redis://localhost:56379/15 \
  .venv/bin/python -m scripts.task012.failure_injection --scenario all
```

Scenarios stop/start only one isolated dependency or worker at a time. They check retained outbox state after Redis interruption, absence of partial ingestion after PostgreSQL interruption, consumer recovery of events accumulated while stopped, `XAUTOCLAIM` recovery of a deliberately abandoned pending entry, durable poison-message dead-lettering, receipt idempotency for a duplicate Redis message, and event recovery after publisher/API restart. Compose `stop` sends SIGTERM and honors each service's configured grace period; the runner checks recent worker logs, bounds shutdown duration, and verifies subsequent delivery. Run `--scenario NAME` to repeat one scenario.

## Consistency expectations

- A successful API transaction creates exactly one canonical event and one outbox row. While Redis is unavailable, the outbox may be pending or claimed; after restoration it should become published.
- An XADD followed by a publisher crash or failed acknowledgement may appear more than once in the Redis stream. A single processing receipt per event is expected; duplicate delivery can increase its attempt count without adding another event-level evaluation run.
- A stopped consumer can leave stream entries unacknowledged. On restart, new reads and idle pending-entry recovery should eventually create receipts and clear pending entries.
- PostgreSQL connection failure before commit should create neither event nor outbox row. A client retry after restoration should then be accepted. PostgreSQL commit followed by a lost HTTP response can instead make an identical retry return `duplicate`.
- Consumer dead-letter rows and stream entries are retained for diagnosis; test events are not purged. Replay tables and `evaluation_runs` remain append-only.

## Measured results

All scenarios passed individually in the isolated Compose project:

| Scenario | Result |
| --- | --- |
| Redis unavailable | Event remained `pending`; after Redis restart it was published and received a `processed` receipt. |
| PostgreSQL unavailable | Ingestion returned HTTP 500; event row was absent after restoration; exact retry returned 202 and was processed. |
| Consumer stopped | Outbox event was published, no receipt appeared while stopped; restart produced a `processed` receipt. |
| Pending recovery | One pending entry was created under a crashed-reader identity; restarted consumer created its receipt and PEL returned from 1 to 0. |
| Poison/dead-letter | Malformed stream payload created one durable dead-letter row and one DLQ stream entry, then was acknowledged; PEL was 0. |
| Duplicate delivery | Receipt `attempt_count` became 2; event-level `evaluation_runs` and conversation replay counts did not change. |
| Publisher restart | Event stayed pending while publisher was stopped; restart published and processed it. |
| API restart | API became ready after restart and subsequently ingested and processed a new event. |
| SIGTERM | Compose stop completed in 0.2135 seconds (under the 20-second grace period), a recent shutdown log was observed, and a new event processed after restart. |
| Restored operation | A new event after infrastructure/worker interruptions was processed. |

Final consistency after smoke/load/failure runs: 1,270 canonical events, 1,270 outbox rows (all published), 1,270 processing receipts, 1,258 evaluation runs, 4 authenticated facts, 2 replay snapshots, 1 dead-letter record, 1,367 Redis stream entries, and 0 PEL entries. Twelve receipts had no evaluation run because their test tenants had no active policy. The 97 stream entries beyond canonical event count were 96 deliberate duplicate deliveries and one poison message. No unexplained missing canonical records or duplicate canonical rows were found. Evaluation and replay history remained append-only.

These tests do not simulate host power loss, disk corruption, AOF fsync failure, partitions beyond stopping a service, or long-duration broker/data-store outages. They do not prove exactly-once delivery or production-scale durability/capacity.
