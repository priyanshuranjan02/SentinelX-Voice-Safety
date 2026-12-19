# SentinelX runtime and load verification plan

## Safety boundary

All Task 012 runtime tests use the separate Compose project `sentinelx-task012`. The override maps its PostgreSQL service to a fresh `sentinelx_test` database on a project-specific named volume, its Redis service to logical database 15, and publishes API/PostgreSQL/Redis on ports 58000/55432/56379. API uses `sentinelx_api`, workers use `sentinelx_runtime`, migrations use the migrator role, and Task 012's policy/credential setup helpers require `TASK012_POLICY_ADMIN_DATABASE_URL` and `TASK012_CREDENTIAL_ISSUER_DATABASE_URL` pointing to the same isolated database with the named roles. These helpers intentionally do not fall back to ordinary `.env` administrative URLs. The one-command `make demo` provisions random roles and grants in a uniquely named disposable project; a persistent load-test project must be provisioned with the documented role scripts first. The existing project's `sentinelx` database and persistent volume are not the target. Do not use `docker compose down -v`; stop services normally and retain the runtime volume for inspection.

The failure-injection runner checks its project prefix and parses merged Compose configuration before it can stop a service, including `MIGRATION_DATABASE_URL`. All standalone runners require `TASK012_DISPOSABLE_TARGET=sentinelx_test` plus API, runtime, credential-issuer, and policy-admin URLs using their named roles against the same local `sentinelx_test` database. Host-run commands must use loopback database hosts and API/Redis endpoints on `TASK012_API_PORT`/`TASK012_REDIS_PORT` (defaults 58000/56379). The Compose demo marks its execution context explicitly and may use only internal `api:8000` and `redis:6379` endpoints; Redis must use DB 15. Loopback hostname checks cannot identify SSH tunnels or other port-forwards, so independently verify the destination service and database identities before destructive failure injection. The acknowledgement is an operator assertion, not proof that a database volume is disposable; verify the project and resource identity before running. Never use application or production URLs.

## Start and smoke test

```sh
docker compose -p sentinelx-task012 -f docker-compose.yml \
  -f scripts/task012/compose.override.yml up --build -d
TASK012_API_URL=http://127.0.0.1:58000 \
TASK012_DISPOSABLE_TARGET=sentinelx_test \
TASK012_DATABASE_URL=${TASK012_DATABASE_URL:?Set the runtime-role URL for sentinelx_test} \
TASK012_API_DATABASE_URL=${TASK012_API_DATABASE_URL:?Set the API-role URL for the same sentinelx_test} \
TASK012_POLICY_ADMIN_DATABASE_URL=${TASK012_POLICY_ADMIN_DATABASE_URL:?Set the policy-admin URL for the same sentinelx_test} \
TASK012_CREDENTIAL_ISSUER_DATABASE_URL=${TASK012_CREDENTIAL_ISSUER_DATABASE_URL:?Set the credential-issuer URL for the same sentinelx_test} \
TASK012_REDIS_URL=redis://localhost:56379/15 \
TASK012_CREDENTIAL_PEPPER=${TASK012_CREDENTIAL_PEPPER:?Set a unique test-only pepper} \
  .venv/bin/python -m scripts.task012.e2e_smoke
```

The smoke path creates an active test policy, submits two transcript segments through FastAPI, verifies published outbox rows, Redis stream entries, consumer receipts and inconclusive per-event evaluation rows, provisions a scoped producer credential through the existing service, submits identity and sensitive-action claims through the authenticated fact API, invokes the controlled replay service, then verifies the PASS replay, input links, idempotent retry, and unchanged event-level evaluation history. IDs have a unique run prefix; records are retained in the disposable database for reconciliation.

## Workload model

Daily calls are converted to event rate explicitly:

`target events/second = calls/day × configured segments/call ÷ 86,400`.

There is no verified production segment-per-call average. The runner therefore requires `--segments-per-call`; every executed value is a synthetic scenario input, never a production estimate. Each segment is one HTTP event, conversations contain the configured number of sequential segments, and text length is controlled independently by `--payload-bytes`.

Profiles:

- `baseline`: average event arrival rate implied by calls/day and segments/call.
- `burst`: average arrival rate multiplied by `--burst-multiplier` for the selected run duration.
- `sustained`: baseline arrival rate over a longer selected duration to reveal queue and connection buildup.
- `duplicate`: repeats identical HTTP submissions and, after first processing, appends a duplicate Redis stream delivery for each event.

Example commands (choose a segments-per-call assumption explicitly). Set the three role URLs to the same disposable `sentinelx_test` database; do not reuse an application or production URL:

```sh
TASK012_DISPOSABLE_TARGET=sentinelx_test TASK012_API_URL=http://127.0.0.1:58000 TASK012_DATABASE_URL=${TASK012_DATABASE_URL:?Set the runtime-role sentinelx_test URL} TASK012_API_DATABASE_URL=${TASK012_API_DATABASE_URL:?Set the API-role URL for the same test database} TASK012_POLICY_ADMIN_DATABASE_URL=${TASK012_POLICY_ADMIN_DATABASE_URL:?Set the policy-admin URL for the same test database} TASK012_CREDENTIAL_ISSUER_DATABASE_URL=${TASK012_CREDENTIAL_ISSUER_DATABASE_URL:?Set the issuer URL for the same test database} TASK012_REDIS_URL=redis://localhost:56379/15 \
  .venv/bin/python -m scripts.task012.load_profile --profile baseline --calls-per-day 100000 --segments-per-call 4 --users 8 --payload-bytes 512 --duration-seconds 30
# Repeat with --profile burst --burst-multiplier 5 --duration-seconds 10
# Repeat with --profile sustained --duration-seconds 300
# Repeat with --profile duplicate --duration-seconds 15
```

Metrics include request counts, duplicate responses, HTTP p50/p95/p99, actual arrival-window throughput, event and outbox counts, oldest pending age, Redis stream length and group PEL count, receipts, evaluation runs, dead letters, event-to-evaluation delay, database connection count, five `SELECT 1` latency samples, and best-effort container CPU/memory snapshots. These measurements are for this local Docker machine only. Application pool checkout/wait metrics are not exported by the current service; `pg_stat_activity` is a connection count, not pool utilization. `SELECT 1` timing is a small database round-trip proxy, not an instrumented application transaction duration.

## Failure scenarios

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

The runner exercises Redis and PostgreSQL stop/start recovery, consumer stopped during ingestion, a deliberately abandoned Redis group pending entry followed by restart/XAUTOCLAIM, duplicate stream delivery, publisher restart, API restart, SIGTERM via Compose stop, and normal post-recovery delivery. It checks persistent rows and queue state. Each infrastructure stop targets only the isolated Task 012 project and retains its volume. Failure injection is sequential and may take several minutes, particularly because Postgres health and the pending-entry idle threshold must elapse.

## Capture environment

Record `docker version`, `docker compose version`, image tags/digests, `python --version`, host OS/architecture, CPU/memory, exact command, configured calls/day, segments/call, concurrency, burst factor, duration, payload bytes, and output JSON for every run. Never extrapolate a short local smoke/load result into production capacity without representative payloads, network, database sizing, retention, and a longer sustained soak.
