# SentinelX Task 012 runtime results

## Status

These are measured local-environment results, not production capacity claims. Reproduce with [benchmark-plan.md](benchmark-plan.md).

## Environment

| Item | Observed value |
| --- | --- |
| Host OS / architecture | macOS 27.2.1, arm64 |
| Host CPU / memory | 10 logical CPUs reported; 16 GiB physical memory |
| Host / project venv / API Python | Host `3.14.6`; project venv `3.12.16`; API container `3.12.8` |
| Docker Engine / Compose | Engine `29.10.1`; Compose `v5.8.1` |
| PostgreSQL / Redis images | `postgres:16.6` / `redis:7.4.1-alpine` |
| Image IDs | PostgreSQL `sha256:557fea37a744d5f4c8faab304b0a90858b53ab119735a88c131fd19dab802f36`; Redis `sha256:c1e88455c85225310bbea54816e9c3f4b5295815e6dbf80c34d40afc6df28275` |
| API image | Built locally from repository Dockerfile using `python:3.12.8-slim`; not published |
| Locked API dependencies | FastAPI `0.115.6`, SQLAlchemy `2.0.36`, psycopg `3.2.3`, Redis `5.2.1`, Alembic `1.14.0`, Uvicorn `0.34.0` |
| Database / Redis target | Isolated Compose `sentinelx_test` / Redis DB 15, dedicated project and named volume |

## End-to-end smoke

Passed: 2 canonical events, 2 published outbox records, 2 matching Redis stream entries, 2 processing receipts, and 2 event-level INCONCLUSIVE evaluation runs. Two authenticated facts produced a `PASS` replay with `complete_relative_to_boundary`; retry returned `duplicate` with the same replay ID. Replay persisted 2 fact links and did not add or alter event-level evaluation runs. The stream length reported by the smoke snapshot was 4 because it included earlier smoke data in the retained Redis DB; there were no PEL entries or dead letters at that point.

## Load profiles

No verified production segment-per-call average exists. Each run used an explicit synthetic assumption of 4 segments per call, 100,000 calls/day, and 512 bytes of transcript text per event.

| Profile | Duration / users | Events / HTTP attempts | Unique events/s | HTTP p50 / p95 / p99 (ms) |
| --- | --- | ---: | ---: | ---: |
| Baseline | 15 s / 8 | 70 / 70 | 4.692 | 10.419 / 16.403 / 29.825 |
| Burst, 5× | 10 s / 16 | 232 / 232 | 23.221 | 5.191 / 8.928 / 34.411 |
| Sustained | 60 s / 8 | 278 / 278 | 4.646 | 9.698 / 19.638 / 80.827 |
| Duplicate delivery | 10 s / 8 | 47 / 94 | 4.723 | 4.862 / 14.099 / 32.960 |

All HTTP attempts returned 202. Total HTTP request throughput was 4.692, 23.221, 4.646, and 9.446 requests/s; effective processed-event throughput through drain was 4.623, 22.935, 4.636, and 4.603 events/s. Duplicate profile: 47 accepted, 47 duplicate API responses (50% duplicate request rate), 0 rejected, and 47 deliberate Redis redeliveries. Each profile drained to 0 pending/claimed/failed outbox rows, 0 consumer PEL entries, and 0 dead-letter records. Queue sampler (0.5-second interval, no sample errors) saw peak pending/claimed outbox and PEL counts of 1/0/1 baseline, 3/3/1 burst, 1/1/1 sustained, and 1/0/0 duplicate. Peak oldest pending age was 89 ms, 93 ms, 143 ms, and 94 ms. Redis lengths were cumulative in the retained DB (761, 993, 1,271, and 1,365), not per-profile counts. For each profile, canonical events, receipts, and evaluation runs matched within that profile's tenant.

Average/max event-to-evaluation delay: baseline 70.3/125.5 ms, burst 65.6/162.4 ms, sustained 71.6/168.8 ms, duplicate 71.0/105.9 ms. PostgreSQL connection counts were 4–5. Five `SELECT 1` samples ranged 0.26–0.47 ms; read-only BEGIN/SELECT/COMMIT round trips ranged 0.59–1.90 ms. These harness probes are not application transaction or SQLAlchemy pool-checkout measurements.

At drain snapshots, container memory was about 68 MiB API, 42–46 MiB PostgreSQL, 5–7 MiB Redis, 52–53 MiB consumer, and 51 MiB publisher. CPU readings were instantaneous and low (API 0.15–0.25%); they are not time-integrated utilization or memory-growth measurements. Docker reported a 7.748 GiB container memory limit.

## Failure injection and reconciliation

All ten scenarios passed individually: Redis outage/recovery, PostgreSQL outage/retry, consumer stopped during ingestion, pending-entry recovery, malformed-event dead-lettering, duplicate delivery, publisher restart, API restart, SIGTERM shutdown/recovery, and restored operation. Publisher SIGTERM stop took 0.2135 seconds and emitted a recent shutdown log. See [failure-injection.md](failure-injection.md) for checks and outcomes.

Final reconciliation: 1,270 canonical events, 1,270 outbox records (all published), 1,270 processing receipts (1,258 evaluated; 12 had no active policy), 1,258 evaluation runs, 4 authenticated facts, 2 replay records, 1 malformed-message dead-letter record, 1,367 stream entries, and 0 pending entries. Redis held all 1,270 canonical event IDs, plus 96 deliberate duplicates and one noncanonical poison entry. No unexplained missing canonical records or duplicate canonical rows were found. Evaluation and replay history was unchanged by duplicate delivery.

## Bottlenecks, optimizations, and limits

No optimization was justified by these small runs. SQLAlchemy pool checkout/wait statistics are not exported; connection counts and SQL round trips are proxies. Queue metrics were sampled every 0.5 seconds during runs, so briefer spikes may be missed. The 60-second sustained scenario is not a long soak. Synthetic traffic and this local machine cannot establish 100,000 production calls/day capacity. The 4-segment assumption is a test input, not a production average.
