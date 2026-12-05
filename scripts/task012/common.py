"""Shared helpers for the isolated Task 012 Compose verification suite."""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from redis import Redis
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from src.db.models import (
    ConsumerDeadLetter, ConversationEvaluationReplay, EvaluationRun, OutboxRecord,
    ProcessingReceipt, StructuredFactRecord, VoiceEvent,
)

API_URL = os.getenv("TASK012_API_URL", "http://127.0.0.1:58000")
DATABASE_URL = os.getenv(
    "TASK012_DATABASE_URL",
    "postgresql+psycopg://sentinelx:sentinelx@localhost:55432/sentinelx_test",
)
REDIS_URL = os.getenv("TASK012_REDIS_URL", "redis://localhost:56379/15")
STREAM_KEY = os.getenv("TASK012_STREAM_KEY", "sentinelx:voice-events")
CONSUMER_GROUP = os.getenv("TASK012_CONSUMER_GROUP", "sentinelx-policy-evaluators")

engine = create_engine(DATABASE_URL, pool_size=5, max_overflow=0, pool_timeout=3)
Session = sessionmaker(bind=engine, expire_on_commit=False)
redis_client = Redis.from_url(REDIS_URL, decode_responses=True, socket_timeout=2)


def post_json(path: str, payload: dict, *, headers: dict[str, str] | None = None, timeout: float = 5):
    request = urllib.request.Request(
        f"{API_URL}{path}",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST",
    )
    started = time.perf_counter()
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, json.loads(response.read()), (time.perf_counter() - started) * 1000
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")
        try:
            body = json.loads(body)
        except ValueError:
            pass
        return exc.code, body, (time.perf_counter() - started) * 1000


def event_payload(event_id: str, tenant: str, conversation: str, sequence: int,
                  text_value: str, occurred_at: datetime | None = None) -> dict:
    return {
        "event_id": event_id,
        "schema_version": 1,
        "event_type": "transcript.segment",
        "tenant_id": tenant,
        "conversation_id": conversation,
        "agent_id": "task012-agent",
        "sequence_no": sequence,
        "speaker": "agent",
        "text": text_value,
        "occurred_at": (occurred_at or datetime.now(timezone.utc)).isoformat().replace("+00:00", "Z"),
    }


def wait_for(predicate, *, timeout: float = 30, interval: float = 0.1, description: str = "condition"):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        try:
            last = predicate()
        except Exception as exc:
            last = f"{type(exc).__name__}: {exc}"
        if last:
            if not isinstance(last, str):
                return last
        time.sleep(interval)
    raise TimeoutError(f"timed out waiting for {description}; last observation={last!r}")


def database_snapshot(tenant_prefix: str | None = None) -> dict:
    with Session() as db:
        pattern = f"{tenant_prefix}%" if tenant_prefix is not None else None
        event_filter = [] if pattern is None else [VoiceEvent.tenant_id.like(pattern)]
        receipt_filter = [] if pattern is None else [ProcessingReceipt.tenant_id.like(pattern)]
        run_filter = [] if pattern is None else [EvaluationRun.tenant_id.like(pattern)]
        fact_filter = [] if pattern is None else [StructuredFactRecord.tenant_id.like(pattern)]
        replay_filter = [] if pattern is None else [ConversationEvaluationReplay.tenant_id.like(pattern)]
        outbox_filter = [] if tenant_prefix is None else [
            OutboxRecord.event_id.like(f"{tenant_prefix}%")
        ]
        events = db.scalar(select(func.count()).select_from(VoiceEvent).where(*event_filter)) or 0
        receipts = db.scalar(select(func.count()).select_from(ProcessingReceipt).where(*receipt_filter)) or 0
        runs = db.scalar(select(func.count()).select_from(EvaluationRun).where(*run_filter)) or 0
        facts = db.scalar(select(func.count()).select_from(StructuredFactRecord).where(*fact_filter)) or 0
        replays = db.scalar(select(func.count()).select_from(ConversationEvaluationReplay).where(*replay_filter)) or 0
        outbox_pending = db.scalar(
            select(func.count()).select_from(OutboxRecord).where(*outbox_filter, OutboxRecord.status == "pending")
        ) or 0
        outbox_claimed = db.scalar(
            select(func.count()).select_from(OutboxRecord).where(*outbox_filter, OutboxRecord.status == "claimed")
        ) or 0
        outbox_failed = db.scalar(
            select(func.count()).select_from(OutboxRecord).where(*outbox_filter, OutboxRecord.status == "failed")
        ) or 0
        oldest_pending = db.scalar(
            select(func.min(OutboxRecord.created_at)).where(*outbox_filter, OutboxRecord.status == "pending")
        )
        dead_letters = db.scalar(
            select(func.count()).select_from(ConsumerDeadLetter).where(
                *([] if pattern is None else [ConsumerDeadLetter.tenant_id.like(pattern)])
            )
        ) or 0
        connections = db.scalar(text(
            "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database()"
        )) or 0
        sample_ms = []
        for _ in range(5):
            started = time.perf_counter()
            db.execute(text("SELECT 1"))
            sample_ms.append((time.perf_counter() - started) * 1000)
        if oldest_pending is not None and oldest_pending.tzinfo is None:
            oldest_pending = oldest_pending.replace(tzinfo=timezone.utc)
        oldest_pending_age = (
            max(0.0, (datetime.now(timezone.utc) - oldest_pending).total_seconds())
            if oldest_pending is not None else None
        )
        delay_filter = " WHERE v.tenant_id LIKE :pattern" if tenant_prefix is not None else ""
        delay_params = {"pattern": f"{tenant_prefix}%"} if tenant_prefix is not None else {}
        event_eval_delay = db.execute(
            text(
                "SELECT avg(extract(epoch FROM (r.evaluated_at - v.received_at))), "
                "max(extract(epoch FROM (r.evaluated_at - v.received_at))) "
                "FROM evaluation_runs r JOIN voice_events v USING (event_id)" + delay_filter
            ),
            delay_params,
        ).one()
    try:
        stream_length = redis_client.xlen(STREAM_KEY)
        pending = redis_client.xpending(STREAM_KEY, CONSUMER_GROUP)
        consumer_pending = pending.get("pending", 0)
    except Exception:
        stream_length = None
        consumer_pending = None
    transaction_roundtrip_ms = []
    for _ in range(5):
        started = time.perf_counter()
        with engine.begin() as connection:
            connection.execute(text("SELECT 1"))
        transaction_roundtrip_ms.append((time.perf_counter() - started) * 1000)
    return {
        "canonical_events": events,
        "outbox_pending": outbox_pending,
        "outbox_claimed": outbox_claimed,
        "outbox_failed": outbox_failed,
        "outbox_oldest_pending_age_seconds": oldest_pending_age,
        "redis_stream_length": stream_length,
        "consumer_pending_entries": consumer_pending,
        "processing_receipts": receipts,
        "evaluation_runs": runs,
        "structured_facts": facts,
        "replay_records": replays,
        "dead_letters": dead_letters,
        "postgres_connections": connections,
        "postgres_select_1_latency_ms_samples": sample_ms,
        "postgres_readonly_transaction_roundtrip_ms_samples": transaction_roundtrip_ms,
        "event_to_evaluation_avg_seconds": float(event_eval_delay[0]) if event_eval_delay[0] is not None else None,
        "event_to_evaluation_max_seconds": float(event_eval_delay[1]) if event_eval_delay[1] is not None else None,
    }


def close_clients() -> None:
    redis_client.close()
    engine.dispose()
