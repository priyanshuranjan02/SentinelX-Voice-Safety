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

### Run
```bash
cp .env.example .env
docker compose up --build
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
2. At-least-once delivery is assumed. Consumers must be idempotent.
3. `event_id` is globally unique in the current demo schema; production deployments should scope uniqueness to tenant and event source if required by the upstream contract.
4. PostgreSQL stores the event and outbox row in one transaction. The publisher transfers outbox records to Redis Streams.
5. LLM analysis is not in the ingestion critical path.
6. No raw audio is stored in this initial scaffold; only transcript text and metadata are accepted.

### Important
This is a development scaffold, not a production security baseline. Before production use, add authentication, tenant authorization, encryption/key management, retention controls, migrations, observability, rate limiting, and a robust multi-worker outbox claiming strategy.
