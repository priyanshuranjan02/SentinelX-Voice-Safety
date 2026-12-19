"""Controlled Compose failure scenarios for the isolated Task 012 project."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import time
import uuid

from sqlalchemy import func, select

from scripts.task012.common import (
    API_URL, Session, close_clients, database_snapshot, event_payload, post_json,
    producer_headers, redis_client, wait_for,
)
from scripts.task012.safety import (
    validate_task012_compose_config,
    validate_task012_run_configuration,
)
from src.db.models import (
    ConsumerDeadLetter, ConversationEvaluationReplay, EvaluationRun,
    OutboxRecord, ProcessingReceipt, VoiceEvent,
)

PROJECT = os.getenv("TASK012_COMPOSE_PROJECT", "sentinelx-task012")
COMPOSE = ["docker", "compose", "-p", PROJECT, "-f", "docker-compose.yml",
           "-f", "scripts/task012/compose.override.yml"]
SCENARIOS = (
    "redis-outage", "postgres-outage", "consumer-stopped", "pending-recovery", "dead-letter",
    "duplicate-delivery", "publisher-restart", "api-restart", "sigterm", "recovery",
)


def compose(*args: str) -> str:
    return subprocess.check_output([*COMPOSE, *args], text=True, timeout=120)


def preflight() -> None:
    if not PROJECT.startswith("sentinelx-task012"):
        raise RuntimeError("refusing failure injection outside the dedicated Task 012 Compose project")
    validate_task012_run_configuration(API_URL, os.getenv("TASK012_REDIS_URL", "redis://localhost:56379/15"))
    try:
        config = json.loads(compose("config", "--format", "json"))
        validate_task012_compose_config(config)
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        raise RuntimeError("Task 012 safety preflight rejected the configured Compose targets") from None


def submit(label: str) -> str:
    event_id = f"t012fail-{label}-{uuid.uuid4().hex[:12]}"
    tenant_id = f"{event_id}-tenant"
    payload = event_payload(
        event_id, tenant_id, f"{event_id}-conversation", 1,
        "controlled failure injection event",
    )
    headers = producer_headers(tenant_id, "task012-agent")
    status, body, _ = post_json("/api/v1/events", payload, headers=headers, timeout=8)
    if status != 202:
        raise RuntimeError(f"event submission failed: HTTP {status}, {body}")
    return event_id


def outbox_status(event_id: str) -> str | None:
    with Session() as db:
        row = db.scalar(select(OutboxRecord).where(OutboxRecord.event_id == event_id))
        return row.status if row else None


def receipt(event_id: str):
    with Session() as db:
        return db.scalar(select(ProcessingReceipt).where(ProcessingReceipt.event_id == event_id))


def wait_complete(event_id: str):
    wait_for(lambda: outbox_status(event_id) == "published", timeout=60, description=f"published {event_id}")
    return wait_for(lambda: receipt(event_id), timeout=60, description=f"processed receipt {event_id}")


def redis_outage() -> dict:
    # Ingestion intentionally fails closed when Redis-backed abuse control is
    # unavailable. Accept the event first, then isolate the publisher outage.
    compose("stop", "outbox-publisher")
    event_id = submit("redis-down")
    wait_for(lambda: outbox_status(event_id) == "pending", timeout=15,
             description="outbox pending while publisher is stopped")
    compose("stop", "redis")
    compose("start", "outbox-publisher")
    wait_for(lambda: outbox_status(event_id) in ("pending", "claimed"), timeout=15,
             description="outbox retained while Redis is unavailable")
    pending_state = outbox_status(event_id)
    compose("start", "redis")
    wait_for(lambda: redis_client.ping(), timeout=30, description="Redis restored")
    result = wait_complete(event_id)
    return {"scenario": "redis-outage", "outbox_during_outage": pending_state,
            "recovered_receipt_status": result.status, "event_id": event_id}


def postgres_outage() -> dict:
    compose("stop", "postgres")
    event_id = f"t012fail-postgres-{uuid.uuid4().hex[:12]}"
    tenant_id = f"{event_id}-tenant"
    payload = event_payload(event_id, tenant_id, f"{event_id}-conversation", 1,
                            "database outage event")
    headers = producer_headers(tenant_id, "task012-agent")
    status, _body, _latency = post_json("/api/v1/events", payload, headers=headers, timeout=8)
    compose("start", "postgres")
    wait_for(lambda: _http_ready(), timeout=90, description="API and PostgreSQL restored")
    if not 500 <= status < 600:
        raise RuntimeError(
            f"expected HTTP 5xx while PostgreSQL was unavailable, observed HTTP {status}"
        )
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(VoiceEvent).where(VoiceEvent.event_id == event_id)) == 0
    retry_status, retry_body, _ = post_json("/api/v1/events", payload, headers=headers, timeout=8)
    if retry_status != 202:
        raise RuntimeError(f"retry after PostgreSQL recovery failed: {retry_status} {retry_body}")
    wait_complete(event_id)
    return {"scenario": "postgres-outage", "http_status_during_outage": status,
            "no_partial_canonical_event": True, "retry_status": retry_status, "event_id": event_id}


def consumer_stopped() -> dict:
    compose("stop", "event-consumer")
    event_id = submit("consumer-stopped")
    wait_for(lambda: outbox_status(event_id) == "published", timeout=45, description="published without consumer")
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt).where(
            ProcessingReceipt.event_id == event_id
        )) == 0
    compose("start", "event-consumer")
    result = wait_complete(event_id)
    return {"scenario": "consumer-stopped", "receipt_after_restart": result.status, "event_id": event_id}


def pending_recovery() -> dict:
    compose("stop", "event-consumer")
    event_id = submit("pending-recovery")
    wait_for(lambda: outbox_status(event_id) == "published", timeout=45, description="published before consumer restart")
    rows = [fields for _mid, fields in redis_client.xrange("sentinelx:voice-events", min="-", max="+")
            if fields.get("event_id") == event_id]
    if not rows:
        raise RuntimeError("published stream message not found for pending-entry setup")
    # Simulate a process that read the message from its group then terminated before
    # PostgreSQL commit and XACK; leaving it pending models a real crash window.
    read = redis_client.xreadgroup("sentinelx-policy-evaluators", "task012-crashed-reader",
                                   {"sentinelx:voice-events": ">"}, count=1, block=1000)
    _require_expected_pending_message(read, event_id)
    pending_before = redis_client.xpending("sentinelx:voice-events", "sentinelx-policy-evaluators")["pending"]
    time.sleep(1.25)  # Compose override configures a 1000 ms XAUTOCLAIM idle threshold.
    compose("start", "event-consumer")
    result = wait_complete(event_id)
    wait_for(lambda: redis_client.xpending("sentinelx:voice-events", "sentinelx-policy-evaluators")["pending"] == 0,
             timeout=30, description="pending entry acknowledged after recovery")
    return {"scenario": "pending-recovery", "pending_before_restart": pending_before,
            "receipt_status": result.status, "pending_after_recovery": 0, "event_id": event_id}


def _require_expected_pending_message(read, expected_event_id: str) -> None:
    returned_event_ids = [
        fields.get("event_id")
        for _stream_name, messages in (read or [])
        for _message_id, fields in messages
        if fields is not None
    ]
    if expected_event_id not in returned_event_ids:
        raise RuntimeError(
            "XREADGROUP did not return the expected pending-recovery event_id "
            f"{expected_event_id!r}; returned event_ids={returned_event_ids!r}"
        )


def duplicate_delivery() -> dict:
    event_id = submit("duplicate")
    wait_complete(event_id)
    rows = [fields for _mid, fields in redis_client.xrange("sentinelx:voice-events", min="-", max="+")
            if fields.get("event_id") == event_id]
    if len(rows) != 1:
        raise RuntimeError(f"expected one initial stream entry, got {len(rows)}")
    with Session() as db:
        runs_before = db.scalar(select(func.count()).select_from(EvaluationRun).where(
            EvaluationRun.event_id == event_id
        ))
        replays_before = db.scalar(select(func.count()).select_from(ConversationEvaluationReplay))
    redis_client.xadd("sentinelx:voice-events", rows[0])
    wait_for(lambda: (receipt(event_id) or type("R", (), {"attempt_count": 0})()).attempt_count >= 2,
             timeout=30, description="duplicate delivery recorded")
    with Session() as db:
        runs_after = db.scalar(select(func.count()).select_from(EvaluationRun).where(
            EvaluationRun.event_id == event_id
        ))
        replays_after = db.scalar(select(func.count()).select_from(ConversationEvaluationReplay))
    if runs_before != runs_after or replays_before != replays_after:
        raise RuntimeError("duplicate delivery unexpectedly changed append-only evaluation/replay history")
    return {"scenario": "duplicate-delivery", "receipt_attempt_count": receipt(event_id).attempt_count,
            "evaluation_and_replay_history_unchanged": True, "event_id": event_id}


def dead_letter() -> dict:
    message_id = redis_client.xadd(
        "sentinelx:voice-events", {"event_id": f"t012-poison-{uuid.uuid4().hex[:8]}",
                                    "payload": "{malformed-json"}
    )
    wait_for(lambda: _dead_letter_recorded(message_id), timeout=30,
             description="malformed stream message dead-letter persistence")
    dlq = redis_client.xrange("sentinelx:voice-events:dead-letter", min="-", max="+")
    assert any(fields.get("source_message_id") == message_id for _mid, fields in dlq)
    pending = redis_client.xpending("sentinelx:voice-events", "sentinelx-policy-evaluators")["pending"]
    if pending != 0:
        raise RuntimeError(f"dead-lettered malformed stream entry remains pending: {pending}")
    return {"scenario": "dead-letter", "stream_message_id": message_id,
            "dead_letter_persisted": True, "dead_letter_stream_written": True,
            "consumer_pending_entries": pending}


def _dead_letter_recorded(message_id: str) -> bool:
    with Session() as db:
        return db.scalar(select(func.count()).select_from(ConsumerDeadLetter).where(
            ConsumerDeadLetter.stream_message_id == message_id
        )) == 1


def publisher_restart() -> dict:
    compose("stop", "outbox-publisher")
    event_id = submit("publisher-restart")
    wait_for(lambda: outbox_status(event_id) == "pending", timeout=15, description="pending with publisher stopped")
    compose("start", "outbox-publisher")
    result = wait_complete(event_id)
    return {"scenario": "publisher-restart", "receipt_status": result.status, "event_id": event_id}


def api_restart() -> dict:
    compose("restart", "api")
    wait_for(_http_ready, timeout=60, description="API readiness after restart")
    event_id = submit("api-restart")
    result = wait_complete(event_id)
    return {"scenario": "api-restart", "receipt_status": result.status, "event_id": event_id}


def sigterm_shutdown() -> dict:
    # `compose stop` sends SIGTERM and waits for the configured 20 second grace period.
    started = time.monotonic()
    compose("stop", "outbox-publisher")
    shutdown_seconds = time.monotonic() - started
    if shutdown_seconds > 20:
        raise RuntimeError(f"publisher shutdown exceeded Compose grace period: {shutdown_seconds:.2f}s")
    logs = compose("logs", "--no-color", "--since=30s", "outbox-publisher")
    clean = "shutdown" in logs.lower() or "stopping" in logs.lower()
    if not clean:
        raise RuntimeError("publisher shutdown did not emit a recent shutdown log")
    compose("start", "outbox-publisher")
    event_id = submit("sigterm")
    result = wait_complete(event_id)
    return {"scenario": "sigterm", "shutdown_seconds": shutdown_seconds,
            "shutdown_log_observed": clean,
            "receipt_after_restart": result.status, "event_id": event_id}


def recovery() -> dict:
    event_id = submit("recovery")
    result = wait_complete(event_id)
    return {"scenario": "recovery", "receipt_status": result.status, "event_id": event_id}


def _http_ready() -> bool:
    import urllib.request

    try:
        with urllib.request.urlopen(f"{API_URL}/health/ready", timeout=3) as response:
            return response.status == 200
    except Exception:
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--scenario", choices=("all", *SCENARIOS), default="all")
    args = parser.parse_args()
    preflight()
    functions = {
        "redis-outage": redis_outage,
        "postgres-outage": postgres_outage,
        "consumer-stopped": consumer_stopped,
        "pending-recovery": pending_recovery,
        "dead-letter": dead_letter,
        "duplicate-delivery": duplicate_delivery,
        "publisher-restart": publisher_restart,
        "api-restart": api_restart,
        "sigterm": sigterm_shutdown,
        "recovery": recovery,
    }
    names = SCENARIOS if args.scenario == "all" else (args.scenario,)
    results = []
    try:
        for name in names:
            results.append(functions[name]())
    finally:
        print(json.dumps({"results": results, "consistency_snapshot": database_snapshot(),
                          "volume_policy": "persistent Compose volumes retained"}, indent=2))
        close_clients()


if __name__ == "__main__":
    main()
