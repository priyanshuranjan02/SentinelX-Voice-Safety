"""Redis Streams consumer with commit-before-XACK processing semantics."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import signal
import socket
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Mapping

from pydantic import ValidationError
from redis import Redis
from redis.exceptions import ResponseError
from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from src.core.config import settings
from src.core.redis_client import create_redis_client as _redis_client
from src.db.models import (
    ConsumerDeadLetter,
    ProcessingReceipt,
    VoiceEvent,
)
from src.db.runtime_preflight import preflight_runtime_database
from src.db.session import SessionLocal, engine
from src.policies.processing import evaluate_receipt, recoverable_mismatch_evidence
from src.schemas.events import CanonicalVoiceEvent
from src.workers.canonical_event import canonical_event_from_db, same_canonical_event
from src.workers.delivery import (
    EXHAUSTED, canonical_digest, retry_backoff, stream_id, terminal_letters, terminal_match,
)

logger = logging.getLogger(__name__)


@dataclass
class ConsumerCounters:
    events_received: int = 0
    events_processed: int = 0
    duplicate_deliveries: int = 0
    evaluations_completed: int = 0
    evaluations_pending: int = 0
    evaluation_failures: int = 0
    processing_failures: int = 0
    retry_attempts: int = 0
    reclaimed_pending: int = 0
    dead_lettered: int = 0
    acknowledgement_failures: int = 0
    trimmed_pending_entries: int = 0
    processing_latency_ms_total: float = 0.0
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add(self, **values: int | float) -> None:
        with self._lock:
            for key, value in values.items():
                setattr(self, key, getattr(self, key) + value)

    def snapshot(self) -> dict[str, int | float]:
        with self._lock:
            return {
                name: getattr(self, name)
                for name in (
                    "events_received", "events_processed", "duplicate_deliveries",
                    "evaluations_completed", "evaluations_pending", "evaluation_failures", "processing_failures",
                    "retry_attempts", "reclaimed_pending", "dead_lettered",
                    "acknowledgement_failures", "trimmed_pending_entries", "processing_latency_ms_total",
                )
            }


@dataclass(frozen=True)
class ProcessOutcome:
    acknowledge: bool
    duplicate: bool = False
    dead_letter: dict[str, str] | None = None
    evaluation_count: int = 0
    pending_evaluation_count: int = 0
    completed_evaluation_count: int = 0
    failed_evaluation_count: int = 0

    @property
    def pending_evaluation(self) -> bool:
        return self.pending_evaluation_count > 0


def create_redis_client() -> Redis:
    # Decode per entry so one invalid byte cannot discard a whole read/claim.
    client = _redis_client(decode_responses=False)
    # redis-py URL query options take precedence over keyword arguments.
    if client.connection_pool.get_encoder().decode_responses:
        client.close()
        raise ValueError("Consumer Redis URL must not override binary response handling")
    return client


def retry_delay(failure_count: int) -> float:
    return retry_backoff(settings.consumer_backoff_base_seconds, settings.consumer_backoff_max_seconds, failure_count)


def ensure_consumer_group(client: Redis) -> None:
    try:
        client.xgroup_create(
            settings.redis_stream_key,
            settings.consumer_group_name,
            id="0-0",
            mkstream=True,
        )
    except ResponseError as exc:
        if "BUSYGROUP" not in str(exc):
            raise


def _safe_text(value, limit=128):
    if not isinstance(value, str) or not value or "\x00" in value:
        return None
    try:
        value.encode("utf-8")
    except UnicodeError:
        return None
    return value[:limit]


def _field_digest(fields) -> str:
    # Hash the complete malformed envelope without retaining invalid bytes.
    def part(value):
        raw = value if isinstance(value, bytes) else str(value).encode("utf-8", errors="surrogatepass")
        return hashlib.sha256(raw).digest()

    pairs = sorted((part(key), part(value)) for key, value in fields.items())
    return hashlib.sha256(b"".join(key + value for key, value in pairs)).hexdigest()


def _decode_fields(fields):
    decoded = {}
    for key, value in fields.items():
        key = key.decode("utf-8") if isinstance(key, bytes) else key
        value = value.decode("utf-8") if isinstance(value, bytes) else value
        if not isinstance(key, str) or not isinstance(value, str) or key in decoded:
            raise ValueError("invalid stream fields")
        decoded[key] = value
    return decoded


def _upsert_dead_letter(
    db: Session,
    *,
    stream_message_id: str,
    fields: Mapping[str, str],
    payload: str,
    error_class: str,
    error_detail: str,
    attempt_count: int = 1,
    raw_digest: str | None = None,
    malformed_digest: str | None = None,
) -> dict[str, str]:
    digest = raw_digest or hashlib.sha256(payload.encode("utf-8", errors="surrogatepass")).hexdigest()
    metadata: dict[str, Any] = {}
    try:
        decoded = json.loads(payload)
        if isinstance(decoded, dict):
            metadata = decoded
    except (TypeError, ValueError, RecursionError):
        pass
    event_id = fields.get("event_id") or metadata.get("event_id")
    safe_event_id = _safe_text(event_id)
    tenant = _safe_text(metadata.get("tenant_id"))
    conversation = _safe_text(metadata.get("conversation_id"))
    sequence = metadata.get("sequence_no")
    if type(sequence) is not int or not 0 <= sequence <= 2147483647:
        sequence = None
    identity = json.dumps(
        [settings.redis_stream_key, stream_message_id, fields.get("event_id"), digest, error_class, malformed_digest],
        separators=(",", ":"),
    )
    delivery_key = hashlib.sha256(identity.encode()).hexdigest()
    safe_metadata = {"source_message_id": stream_message_id, "delivery_key": delivery_key}
    for key in ("schema_version", "event_type", "agent_id", "speaker", "occurred_at"):
        value = metadata.get(key)
        if _safe_text(value, 256):
            safe_metadata[key] = value[:256]
        elif type(value) is int and 0 <= value <= 2147483647:
            safe_metadata[key] = value
    if error_class == EXHAUSTED:
        safe_metadata["canonical_sha256"] = None
        try:
            candidate = CanonicalVoiceEvent.model_validate(metadata)
        except ValidationError:
            pass
        else:
            if candidate.event_id == fields.get("event_id"):
                safe_metadata["canonical_sha256"] = canonical_digest(candidate)
    now = datetime.now(timezone.utc)
    statement = pg_insert(ConsumerDeadLetter).values(
        stream_message_id=stream_message_id,
        event_id=safe_event_id,
        tenant_id=tenant,
        conversation_id=conversation,
        sequence_no=sequence,
        payload_sha256=digest,
        event_metadata=safe_metadata,
        error_class=error_class[:128],
        error_detail=error_detail[:2000],
        attempt_count=max(1, attempt_count),
        first_seen_at=now,
        last_seen_at=now,
    )
    # Retain legacy stream-ID lookup for the first observation. A reused ID
    # must never update another delivery. Hex keys cannot be Redis numeric IDs.
    for storage_key in (stream_message_id, delivery_key):
        insert = statement.values(stream_message_id=storage_key)
        result = db.execute(insert.on_conflict_do_update(
            index_elements=["stream_message_id"],
            where=ConsumerDeadLetter.event_metadata["delivery_key"].astext == delivery_key,
            set_={
                "attempt_count": func.greatest(ConsumerDeadLetter.attempt_count + 1, max(1, attempt_count)),
                "last_seen_at": now,
            },
        ).returning(ConsumerDeadLetter.id))
        if result.scalar_one_or_none() is not None:
            break
    else:
        raise RuntimeError("dead-letter identity conflict")
    return {
        "source_stream": settings.redis_stream_key,
        "source_message_id": stream_message_id,
        "delivery_key": delivery_key,
        "event_id": safe_event_id or "",
        "tenant_id": tenant or "",
        "conversation_id": conversation or "",
        "sequence_no": str(sequence) if sequence is not None else "",
        "payload_sha256": digest,
        "event_metadata": json.dumps(safe_metadata, sort_keys=True),
        "error_class": error_class[:128],
        "error_detail": error_detail[:1000],
    }


def process_message(
    session_factory: sessionmaker,
    stream_message_id: str,
    fields: Mapping[str, str] | None,
) -> ProcessOutcome:
    """Validate, persist receipt/evaluations atomically, and return ack instruction.

    This function performs no Redis operations. The caller XACKs only after its
    PostgreSQL transaction has committed and, for poison messages, after DLQ XADD.
    """
    if fields is None:
        return ProcessOutcome(acknowledge=False)
    try:
        fields = _decode_fields(fields)
    except (ValueError, TypeError):
        raw = fields.get(b"payload", fields.get("payload", b""))
        if not isinstance(raw, bytes):
            raw = str(raw).encode("utf-8", errors="surrogatepass")
        with session_factory.begin() as db:
            dead_letter = _upsert_dead_letter(
                db, stream_message_id=stream_message_id, fields={}, payload="",
                raw_digest=hashlib.sha256(raw).hexdigest(),
                malformed_digest=_field_digest(fields),
                error_class="invalid_stream_fields", error_detail="invalid stream encoding or fields",
            )
        return ProcessOutcome(True, dead_letter=dead_letter)
    payload = fields.get("payload", "")
    stream_event_id = fields.get("event_id", "")
    try:
        parsed = json.loads(payload)
        if not isinstance(parsed, dict):
            raise ValueError("payload must be a JSON object")
        canonical = CanonicalVoiceEvent.model_validate(parsed)
        if not _safe_text(stream_event_id) or not stream_event_id.strip() or stream_event_id != canonical.event_id:
            raise ValueError("stream event_id does not match payload event_id")
    except ValidationError:
        details = "invalid canonical event"
        with session_factory.begin() as db:
            dead_letter = _upsert_dead_letter(
                db, stream_message_id=stream_message_id, fields=fields, payload=payload,
                error_class="event_validation_error", error_detail=details or "invalid canonical event",
            )
        return ProcessOutcome(True, dead_letter=dead_letter)
    except (TypeError, ValueError, RecursionError):
        detail = "invalid event envelope"
        with session_factory.begin() as db:
            dead_letter = _upsert_dead_letter(
                db, stream_message_id=stream_message_id, fields=fields, payload=payload,
                error_class="malformed_event", error_detail=detail,
            )
        return ProcessOutcome(True, dead_letter=dead_letter)

    payload_hash = canonical_digest(canonical)
    now = datetime.now(timezone.utc)
    with session_factory.begin() as db:
        # Never let untrusted Redis content claim the unique event ID.
        source_event = db.scalar(
            select(VoiceEvent).where(VoiceEvent.event_id == canonical.event_id)
        )
        if source_event is None or not same_canonical_event(canonical, canonical_event_from_db(source_event)):
            existing = db.scalar(
                select(ProcessingReceipt.id).where(ProcessingReceipt.event_id == canonical.event_id)
            )
            dead_letter = _upsert_dead_letter(
                db, stream_message_id=stream_message_id, fields=fields, payload=payload,
                error_class="event_id_payload_conflict" if existing else "canonical_event_mismatch",
                error_detail="Redis event does not match the persisted canonical event",
            )
            return ProcessOutcome(True, dead_letter=dead_letter)

        # A restored pending entry can outlive the original DLQ XADD/XACK.
        terminal = terminal_match(
            terminal_letters(db, [canonical.event_id]).get(canonical.event_id), canonical.event_id, parsed,
        )
        if terminal is not None:
            dead_letter = _upsert_dead_letter(
                db, stream_message_id=stream_message_id, fields=fields, payload=payload,
                error_class=EXHAUSTED, error_detail="event processing exceeded the configured delivery attempt limit",
                attempt_count=terminal.attempt_count,
            )
            return ProcessOutcome(True, duplicate=True, dead_letter=dead_letter)

        insert_receipt = pg_insert(ProcessingReceipt).values(
            event_id=canonical.event_id,
            tenant_id=canonical.tenant_id,
            conversation_id=canonical.conversation_id,
            sequence_no=canonical.sequence_no,
            first_stream_message_id=stream_message_id,
            payload_sha256=payload_hash,
            status="processed",
            evaluation_status="not_started",
            first_processed_at=now,
            last_processed_at=now,
            attempt_count=1,
        ).on_conflict_do_nothing(index_elements=["event_id"]).returning(ProcessingReceipt.id)
        inserted = db.scalar(insert_receipt) is not None
        receipt = db.scalar(
            select(ProcessingReceipt)
            .where(ProcessingReceipt.event_id == canonical.event_id)
            .with_for_update()
        )
        assert receipt is not None

        # Older consumers reserved a receipt before canonical validation. Only
        # recover a never-evaluated mismatch with independent durable evidence.
        evidence = None
        if not inserted and receipt.status == "dead_lettered":
            evidence = db.scalar(
                recoverable_mismatch_evidence()
                .where(ProcessingReceipt.id == receipt.id)
                .with_for_update(of=ConsumerDeadLetter)
            )
            if evidence is None:
                # Never manufacture missing evidence by dead-lettering the retry
                # as another original mismatch, even after stream ID reuse.
                logger.error("Historical receipt %s requires manual review", receipt.id)
                return ProcessOutcome(acknowledge=False)
        if evidence is not None:
            # Archive the normalized digest alongside the untouched raw digest.
            # Never replace an earlier recovery record or malformed metadata.
            metadata = evidence.event_metadata
            if not isinstance(metadata, dict) or "receipt_recovery" in metadata:
                logger.error("Conflicting recovery evidence for receipt %s", receipt.id)
                return ProcessOutcome(acknowledge=False)
            evidence.event_metadata = {
                **metadata,
                "receipt_recovery": {
                    "original_canonical_sha256": receipt.payload_sha256,
                    "corrected_stream_message_id": stream_message_id,
                    "recovered_at": now.isoformat(),
                },
            }
            receipt.tenant_id = canonical.tenant_id
            receipt.conversation_id = canonical.conversation_id
            receipt.sequence_no = canonical.sequence_no
            receipt.payload_sha256 = payload_hash
            receipt.attempt_count += 1
            receipt.error_class = receipt.error_detail = None
        elif receipt.payload_sha256 != payload_hash or (
            receipt.tenant_id,
            receipt.conversation_id,
            receipt.sequence_no,
        ) != (canonical.tenant_id, canonical.conversation_id, canonical.sequence_no):
            dead_letter = _upsert_dead_letter(
                db,
                stream_message_id=stream_message_id,
                fields=fields,
                payload=payload,
                error_class="event_id_payload_conflict",
                error_detail="event_id was previously received with a different canonical payload",
            )
            return ProcessOutcome(True, dead_letter=dead_letter)

        if not inserted and evidence is None:
            receipt.attempt_count += 1
            receipt.last_processed_at = now
            return ProcessOutcome(True, duplicate=True)

        evaluation_status, evaluation_count, pending_count, completed_count, failed_count = evaluate_receipt(
            db, receipt=receipt, event=source_event,
        )
        receipt.status = "processed_with_errors" if evaluation_status == "processed_with_errors" else "processed"
        receipt.evaluation_status = {
            "no_active_policy": "no_active_policy",
            "processed_with_errors": "failed",
        }.get(evaluation_status, "evaluated")
        receipt.last_processed_at = now
        return ProcessOutcome(
            True,
            evaluation_count=evaluation_count,
            pending_evaluation_count=pending_count,
            completed_evaluation_count=completed_count,
            failed_evaluation_count=failed_count,
        )


def _process_and_ack(
    client: Redis,
    session_factory: sessionmaker,
    message_id: str,
    fields: Mapping[str, str] | None,
    counters: ConsumerCounters,
) -> None:
    started = time.monotonic()
    if fields is None:
        logger.warning(
            "Skipping Redis pending entry with no stream fields",
            extra={"stream_message_id": message_id, "trimmed_pending": True},
        )
        counters.add(trimmed_pending_entries=1)
        _ack_missing_pending(client, message_id, counters)
        return
    counters.add(events_received=1)
    try:
        outcome = process_message(session_factory, message_id, fields)
    except Exception as exc:
        deliveries = _pending_delivery_count(client, message_id)
        if deliveries >= settings.consumer_max_attempts:
            try:
                outcome = dead_letter_failed_message(
                    session_factory, message_id, fields,
                    error_class="processing_attempts_exhausted",
                    error_detail="event processing exceeded the configured delivery attempt limit",
                    attempt_count=deliveries,
                )
            except Exception:
                counters.add(processing_failures=1, retry_attempts=1)
                logger.error(
                    "Could not persist exhausted delivery to dead-letter storage",
                    extra={"stream_message_id": message_id, "delivery_count": deliveries},
                )
                return
        else:
            counters.add(processing_failures=1, retry_attempts=1)
            logger.error(
                "Consumer database processing failed",
                extra={"stream_message_id": message_id, "error_class": type(exc).__name__},
            )
            return  # Leave pending; XAUTOCLAIM recovers it after the configured idle time.

    if not outcome.acknowledge:
        counters.add(retry_attempts=1)
        logger.warning("Consumer deferred acknowledgement", extra={"stream_message_id": message_id})
        return

    if outcome.failed_evaluation_count:
        logger.error("consumer_evaluation_failed stream_id=%s count=%d", message_id, outcome.failed_evaluation_count)
    if outcome.dead_letter is not None:
        logger.error("consumer_dead_letter class=%s stream_id=%s", outcome.dead_letter.get("error_class"), message_id)
        try:
            client.xadd(
                settings.consumer_dead_letter_stream,
                outcome.dead_letter,
            )
        except Exception:
            counters.add(processing_failures=1, retry_attempts=1)
            logger.error("Dead-letter stream append failed", extra={"stream_message_id": message_id})
            return

    try:
        if client.xack(settings.redis_stream_key, settings.consumer_group_name, message_id) == 0:
            logger.warning("Consumer XACK found no pending entry stream_id=%s", message_id)
    except Exception:
        counters.add(acknowledgement_failures=1)
        logger.error(
            "Consumer XACK failed after PostgreSQL commit",
            extra={"stream_message_id": message_id, "duplicate_safe": True},
        )
        return

    elapsed_ms = (time.monotonic() - started) * 1000
    counters.add(
        events_processed=0 if outcome.duplicate else 1,
        duplicate_deliveries=1 if outcome.duplicate else 0,
        evaluations_completed=outcome.completed_evaluation_count,
        evaluations_pending=outcome.pending_evaluation_count,
        evaluation_failures=outcome.failed_evaluation_count,
        dead_lettered=1 if outcome.dead_letter else 0,
        processing_latency_ms_total=elapsed_ms,
    )
    logger.info(
        "Consumer event handled",
        extra={
            "stream_message_id": message_id,
            "duplicate": outcome.duplicate,
            "dead_lettered": outcome.dead_letter is not None,
            "evaluation_count": outcome.evaluation_count,
            "pending_evaluation": outcome.pending_evaluation,
            "processing_latency_ms": round(elapsed_ms, 3),
        },
    )


def _pending_delivery_count(client: Redis, message_id: str) -> int:
    try:
        pending = client.xpending_range(
            settings.redis_stream_key,
            settings.consumer_group_name,
            min=message_id,
            max=message_id,
            count=1,
        )
        return int(pending[0].get("times_delivered", 0)) if pending else 0
    except Exception:
        logger.error("Could not read pending delivery count", extra={"stream_message_id": message_id})
        return 0


def dead_letter_failed_message(
    session_factory: sessionmaker,
    message_id: str,
    fields: Mapping[str, str] | None,
    *,
    error_class: str,
    error_detail: str,
    attempt_count: int,
) -> ProcessOutcome:
    if fields is None:
        return ProcessOutcome(acknowledge=False)
    fields = _decode_fields(fields)
    payload = fields.get("payload", "")
    with session_factory.begin() as db:
        dead_letter = _upsert_dead_letter(
            db,
            stream_message_id=message_id,
            fields=fields,
            payload=payload,
            error_class=error_class,
            error_detail=error_detail,
            attempt_count=attempt_count,
        )
    return ProcessOutcome(True, dead_letter=dead_letter)


def _checked_message_id(value):
    try:
        return stream_id(value)
    except ValueError:
        logger.error("Invalid Redis stream ID; entry left unacknowledged")
        return None


def recover_pending(
    client: Redis,
    consumer_name: str,
    session_factory: sessionmaker,
    counters: ConsumerCounters,
    start_id: str = "0-0",
    stop_event: threading.Event | None = None,
) -> str:
    if stop_event is not None and stop_event.is_set():
        return start_id
    response = client.xautoclaim(
        settings.redis_stream_key,
        settings.consumer_group_name,
        consumer_name,
        settings.consumer_claim_idle_ms,
        start_id=start_id,
        count=settings.consumer_batch_size,
    )
    next_id = _checked_message_id(response[0]) or "0-0"
    messages = response[1] or []
    deleted_ids = response[2] if len(response) > 2 and response[2] else []
    handled_ids: set[str] = set()
    counters.add(trimmed_pending_entries=len(deleted_ids))
    # Redis 7+ removes these stale IDs from the PEL during XAUTOCLAIM. XACK is an
    # idempotent cleanup if a reference remains; it returns zero if already removed.
    for message_id in deleted_ids:
        message_id = _checked_message_id(message_id)
        if message_id is None:
            continue
        handled_ids.add(message_id)
        logger.warning(
            "Redis XAUTOCLAIM reported a trimmed pending entry",
            extra={"stream_message_id": message_id, "trimmed_pending": True},
        )
        if stop_event is not None and stop_event.is_set():
            break
        _ack_missing_pending(client, message_id, counters)

    for message_id, fields in messages:
        message_id = _checked_message_id(message_id)
        if message_id is None:
            continue
        if stop_event is not None and stop_event.is_set():
            break
        if message_id in handled_ids:
            continue
        if fields is None:
            counters.add(trimmed_pending_entries=1)
            logger.warning(
                "Redis XAUTOCLAIM returned a pending ID with no fields",
                extra={"stream_message_id": message_id, "trimmed_pending": True},
            )
            if stop_event is not None and stop_event.is_set():
                break
            _ack_missing_pending(client, message_id, counters)
            continue
        counters.add(reclaimed_pending=1)
        _process_and_ack(client, session_factory, message_id, fields, counters)
    return next_id


def _ack_missing_pending(client: Redis, message_id: str, counters: ConsumerCounters) -> None:
    """Idempotently remove a PEL reference whose stream payload no longer exists."""
    try:
        client.xack(settings.redis_stream_key, settings.consumer_group_name, message_id)
    except Exception:
        counters.add(acknowledgement_failures=1)
        logger.error(
            "Could not clear trimmed Redis pending entry",
            extra={"stream_message_id": message_id, "trimmed_pending": True},
        )


def read_new_messages(client: Redis, consumer_name: str):
    return client.xreadgroup(
        settings.consumer_group_name,
        consumer_name,
        {settings.redis_stream_key: ">"},
        count=settings.consumer_batch_size,
        block=settings.consumer_block_ms,
    )


def _install_signal_handlers(stop_event: threading.Event):
    previous = {}
    shutdown_deadline: list[float | None] = [None]

    def request_shutdown(signum, _frame):
        logger.info("Consumer received shutdown signal", extra={"signal": signum})
        if shutdown_deadline[0] is None:
            shutdown_deadline[0] = time.monotonic() + settings.consumer_shutdown_timeout_seconds
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[sig] = signal.signal(sig, request_shutdown)
    return previous, shutdown_deadline


def main(
    *,
    stop_event: threading.Event | None = None,
    redis_client: Redis | None = None,
    session_factory: sessionmaker = SessionLocal,
    install_signals: bool = True,
) -> None:
    preflight_runtime_database()
    stop_event = stop_event or threading.Event()
    consumer_name = settings.consumer_name or f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:8]}"
    client = redis_client or create_redis_client()
    owns_client = redis_client is None
    counters = ConsumerCounters()
    if install_signals:
        previous_handlers, shutdown_deadline = _install_signal_handlers(stop_event)
    else:
        previous_handlers, shutdown_deadline = {}, [None]
    failures = 0
    group_ready = False
    recovery_cursor = "0-0"
    next_recovery = 0.0
    try:
        while not stop_event.is_set():
            try:
                if not group_ready:
                    ensure_consumer_group(client)
                    group_ready = True
                if stop_event.is_set():
                    break
                now = time.monotonic()
                if now >= next_recovery:
                    recovery_cursor = recover_pending(
                        client,
                        consumer_name,
                        session_factory,
                        counters,
                        recovery_cursor,
                        stop_event=stop_event,
                    )
                    if recovery_cursor == "0-0":
                        next_recovery = now + settings.consumer_recovery_interval_seconds

                if stop_event.is_set():
                    deadline = shutdown_deadline[0]
                    if deadline is not None and time.monotonic() > deadline:
                        logger.error(
                            "Consumer shutdown deadline exceeded after recovery",
                            extra={"shutdown_timeout_seconds": settings.consumer_shutdown_timeout_seconds},
                        )
                    break
                batches = read_new_messages(client, consumer_name)
                failures = 0
                for _stream, messages in batches:
                    for message_id, fields in messages:
                        if stop_event.is_set():
                            break
                        checked = _checked_message_id(message_id)
                        if checked is not None:
                            _process_and_ack(client, session_factory, checked, fields, counters)
                        deadline = shutdown_deadline[0]
                        if deadline is not None and time.monotonic() > deadline:
                            logger.error(
                                "Consumer shutdown deadline exceeded after current message completed",
                                extra={"shutdown_timeout_seconds": settings.consumer_shutdown_timeout_seconds},
                            )
                            stop_event.set()
                            break
                    if stop_event.is_set():
                        break
                logger.info("Consumer counters", extra={"consumer_counters": counters.snapshot()})
            except Exception as exc:
                failures += 1
                # Redis may have lost/recreated the group between polling and recovery.
                if isinstance(exc, ResponseError) and "NOGROUP" in str(exc):
                    group_ready = False
                delay = retry_delay(failures)
                logger.error("Consumer poll/recovery failed; backing off", extra={"retry_delay": delay})
                stop_event.wait(delay)
    finally:
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
        try:
            if owns_client:
                client.close()
        finally:
            engine.dispose()
            deadline = shutdown_deadline[0]
            if deadline is not None and time.monotonic() > deadline:
                logger.error(
                    "Consumer shutdown exceeded configured timeout",
                    extra={"shutdown_timeout_seconds": settings.consumer_shutdown_timeout_seconds},
                )


if __name__ == "__main__":
    logging.basicConfig(level=settings.log_level)
    main()
