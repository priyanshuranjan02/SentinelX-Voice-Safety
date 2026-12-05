# Performance Benchmark and Recovery Report

## Scope and environment

Measurements were made 2026-12-05 on a fresh uniquely named Task 012 Compose project. The host reported macOS 27.2.1 arm64; Docker Engine 29.10.1 / Compose 5.8.1 ran Linux aarch64 containers with 10 CPUs and an 8,319,438,848-byte Docker memory limit. Host physical memory could not be read under the current permission boundary. The API image uses Python 3.12.8; the host runner used Python 3.12.16. Services used `postgres:16.6`, `redis:7.4.1-alpine`, PostgreSQL database `sentinelx_test`, Redis logical DB 15, and a separate named volume. Redis uses AOF with `appendfsync everysec`.

All profiles used synthetic 512-byte transcript text, 100,000 calls/day as an input target, and an explicit four-segments-per-call assumption (4.6296 target events/second). That segment average is not known for real traffic. Profiles ran sequentially against this disposable project. Each drained with no pending/claimed/failed outbox rows, no consumer PEL entries, and no dead letters. The profile sampler polled queues every 0.5 seconds; it can miss shorter spikes. No time-integrated CPU or memory samples were emitted in this run.

## Directly measured profiles

| Profile | Arrival duration | Unique events / HTTP attempts | HTTP attempts/s | Unique accepted events/s | Processed events/s | HTTP p50 / p95 / p99 (ms) | Errors / duplicate API responses | Peak outbox pending / claimed | Peak consumer PEL | Peak DB connections |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Baseline | 14.92 s | 70 / 70 | 4.693 | 4.693 | 4.656 | 9.42 / 23.46 / 27.94 | 0 / 0 | 1 / 1 | 1 | 6 |
| Burst, 5× | 9.99 s | 232 / 232 | 23.228 | 23.228 | 22.952 | 5.34 / 16.39 / 33.10 | 0 / 0 | 4 / 2 | 1 | 6 |
| Sustained | 59.85 s | 278 / 278 | 4.645 | 4.645 | 4.636 | 9.45 / 17.73 / 28.11 | 0 / 0 | 1 / 1 | 1 | 7 |
| Duplicate delivery | 9.95 s | 47 / 94 | 9.451 | 4.726 | 4.590 | 5.62 / 13.91 / 15.08 | 0 / 47 identical duplicate responses | 1 / 1 | 1 | 8 |

The duplicate profile injected 47 repeated HTTP requests and 47 deliberate Redis redeliveries. The run reported 47 unique accepted event IDs and drained with no duplicate receipts, failed outbox records, pending claims, PEL entries or dead letters. These outcomes support the tested idempotency path for this workload; they do not imply exactly-once transport.

Mean/max event-to-evaluation delay was 66.68/157.50 ms baseline, 72.44/159.48 ms burst, 72.96/175.06 ms sustained and 65.68/143.50 ms duplicate. Database connection peaks were 6–8. Harness `SELECT 1` probes ranged 0.215–0.496 ms and read-only transaction round-trips ranged 0.582–2.174 ms; these are not application transaction or pool-checkout timings. The primary profile harness emitted no resource samples (`container_cpu_memory: []`); the separate sampled burst below provides short snapshots.

An additional 10-second 5× burst was run with an external `docker stats` sampler to capture resource usage. It accepted 232 unique events at 23.227/s, processed 22.943/s, observed HTTP p50/p95/p99 of 5.51/22.84/51.64 ms, 0 rejected requests, peak outbox 4 pending/2 claimed, peak PEL 1 and peak 8 PostgreSQL connections. The sampler collected 26 samples per service. Maximum instantaneous CPU / memory during those samples was: API 25.25% / 84.59 MiB; event consumer 13.56% / 55.45 MiB; finding projector 7.24% / 52.05 MiB; outbox publisher 10.48% / 54.37 MiB; PostgreSQL 15.99% / 63.59 MiB; Redis 2.74% / 17.95 MiB; risk projector 1.14% / 50.11 MiB. This is a short point-sampled profile, not a resource trend or saturation test.

## Recovery verification

Each Task 012 failure scenario was run as a separate process against the same isolated project because the earlier combined runner can reuse stale pooled connections after PostgreSQL restart. All ten completed successfully: Redis outage/recovery, PostgreSQL outage, consumer stopped during ingestion, pending-entry recovery, malformed-event dead-lettering, duplicate delivery, publisher restart, API restart, SIGTERM shutdown/recovery, and restored operation. Results were written to `/tmp/sentinelx-final-failure-<scenario>.json`; the temporary files are evidence artifacts, not repository deliverables. PostgreSQL-outage assertions observed HTTP 500, no persisted canonical event, and HTTP 202 on retry. Redis outage left the outbox claimed before recovery and then produced a processed receipt. Pending recovery moved PEL size from 1 to 0 and produced a processed receipt; malformed-message dead-lettering persisted the record and cleared PEL. Duplicate Redis delivery raised receipt attempts to 2 while evaluation/replay history stayed unchanged. Publisher SIGTERM completed in 0.221 seconds and the restarted publisher delivered a subsequent event.

The final `make demo` command completed in 23.814 seconds including cleanup, with Docker image layers cached. It ran from `2026-12-05T05:44:14.083997Z` to `2026-12-05T05:44:37.897713Z` and reported two events published/consumed, two receipts and evaluation runs, two authenticated facts, and one idempotent PASS replay. This run confirms clean database setup, not cold image-pull time.

## Interpretation and limitations

The baseline and 60-second sustained profile delivered approximately 4.6 events/second, close to the synthetic 4.63 events/second derived from the chosen four-segment assumption. This is a short test, not evidence that the product can process 100,000 real calls/day. There is no production segment distribution, payload corpus, network topology, database sizing, retention profile or representative call model. The five-times burst lasted only ten seconds. No long soak, CPU/memory trend, failure under disk exhaustion, host power-loss test, or AOF recovery after hard restart was performed.

At 10× the measured sustained event rate (about 46 events/second), likely constraints to test first are PostgreSQL transaction/pool saturation, lock contention when many segments share one conversation projection, and bounded publisher/consumer batch and poll cadence. These are hypotheses from the current query/locking structure, not observed 10× failures. Next benchmark should instrument SQLAlchemy pool wait/checkout and transaction timing, record time-series CPU/memory and queue age, test separate and hot-conversation workloads, then scale API/worker counts only within the database connection budget. Tune batch/poll parameters only after those measurements. Do not claim 100,000-call capacity from the present results.
