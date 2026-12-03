# SentinelX Architecture — ADR-001

## Decision
Start as an event-driven modular monolith with separately runnable workers.

## Context
The challenge requires continuous auditing at a target scale of 100,000 calls/day, but the initial implementation must remain easy to run, inspect, and reproduce within a three-minute evaluation setup.

## Decisions
- FastAPI exposes ingestion and operational endpoints.
- PostgreSQL is the authoritative store for accepted events and audit evidence.
- A transactional outbox prevents the database-write / queue-publish dual-write gap.
- Redis Streams provides asynchronous transport.
- Deterministic policy checks will remain independent of LLM availability.
- Semantic analysis will be asynchronous and will not block ingestion.
- Consumers assume at-least-once delivery and enforce idempotency.

## Consequences
- Simpler local deployment and faster iteration.
- The outbox publisher must eventually gain row claiming/locking for multiple publisher replicas.
- Database migrations must replace `create_all` before production.
- The current scaffold does not yet implement the semantic analyzer or policy registry.
