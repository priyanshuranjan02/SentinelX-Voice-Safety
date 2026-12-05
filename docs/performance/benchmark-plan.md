# SentinelX runtime and load verification plan

## Safety boundary

All Task 012 runtime tests use the separate Compose project `sentinelx-task012`. The override maps its PostgreSQL service to a fresh `sentinelx_test` database on a project-specific named volume, its Redis service to logical database 15, and publishes API/PostgreSQL/Redis on ports 58000/55432/56379. The existing project's `sentinelx` database and persistent volume are not the target. Do not use `docker compose down -v`; stop services normally and retain the runtime volume for inspection.

The failure-injection runner checks its project prefix and parses Compose configuration before it can stop a service. Keep `TASK012_COMPOSE_PROJECT` at its default or use a project name beginning `sentinelx-task012`. Do not point the host-side `TASK012_DATABASE_URL` anywhere except `sentinelx_test`.

## Start and smoke test

```sh
docker compose -p sentinelx-task012 -f docker-compose.yml \
  -f scripts/task012/compose.override.yml up --build -d
TASK012_API_URL=http://127.0.0.1:58000 \
TASK012_DATABASE_URL=postgresql+psycopg://sentinelx:sentinelx@localhost:55432/sentinelx_test \
TASK012_REDIS_URL=redis://localhost:56379/15 \
TASK012_CREDENTIAL_PEPPER=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef \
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

Example commands (choose a segments-per-call assumption explicitly):

```sh
TASK012_API_URL=http://127.0.0.1:58000 TASK012_DATABASE_URL=postgresql+psycopg://sentinelx:sentinelx@localhost:55432/sentinelx_test TASK012_REDIS_URL=redis://localhost:56379/15 \
  .venv/bin/python -m scripts.task012.load_profile --profile baseline --calls-per-day 100000 --segments-per-call 4 --users 8 --payload-bytes 512 --duration-seconds 30
# Repeat with --profile burst --burst-multiplier 5 --duration-seconds 10
# Repeat with --profile sustained --duration-seconds 300
# Repeat with --profile duplicate --duration-seconds 15
```

Metrics include request counts, duplicate responses, HTTP p50/p95/p99, actual arrival-window throughput, event and outbox counts, oldest pending age, Redis stream length and group PEL count, receipts, evaluation runs, dead letters, event-to-evaluation delay, database connection count, five `SELECT 1` latency samples, and best-effort container CPU/memory snapshots. These measurements are for this local Docker machine only. Application pool checkout/wait metrics are not exported by the current service; `pg_stat_activity` is a connection count, not pool utilization. `SELECT 1` timing is a small database round-trip proxy, not an instrumented application transaction duration.

## Failure scenarios

```sh
TASK012_API_URL=http://127.0.0.1:58000 TASK012_DATABASE_URL=postgresql+psycopg://sentinelx:sentinelx@localhost:55432/sentinelx_test TASK012_REDIS_URL=redis://localhost:56379/15 \
  .venv/bin/python -m scripts.task012.failure_injection --scenario all
```

The runner exercises Redis and PostgreSQL stop/start recovery, consumer stopped during ingestion, a deliberately abandoned Redis group pending entry followed by restart/XAUTOCLAIM, duplicate stream delivery, publisher restart, API restart, SIGTERM via Compose stop, and normal post-recovery delivery. It checks persistent rows and queue state. Each infrastructure stop targets only the isolated Task 012 project and retains its volume. Failure injection is sequential and may take several minutes, particularly because Postgres health and the pending-entry idle threshold must elapse.

## Capture environment

Record `docker version`, `docker compose version`, image tags/digests, `python --version`, host OS/architecture, CPU/memory, exact command, configured calls/day, segments/call, concurrency, burst factor, duration, payload bytes, and output JSON for every run. Never extrapolate a short local smoke/load result into production capacity without representative payloads, network, database sizing, retention, and a longer sustained soak.
