import json
import logging
import signal
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

from pydantic import ValidationError
from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError, TimeoutError as RedisTimeoutError
from sqlalchemy import case, func, select, tuple_, update

from src.core.config import settings
from src.core.redis_client import create_redis_client
from src.db.models import ConsumerDeadLetter, OutboxRecord, ProcessingReceipt, VoiceEvent
from src.db.runtime_preflight import preflight_runtime_database
from src.db.session import SessionLocal, engine
from src.policies.processing import recoverable_mismatch_evidence
from src.schemas.events import CanonicalVoiceEvent
from src.workers.canonical_event import canonical_event_from_db, same_canonical_event
from src.workers.delivery import EXHAUSTED, retry_backoff, stream_id as checked_id, terminal_letters, terminal_match

logger = logging.getLogger(__name__)
Claim = tuple[int, str, str, dict[str, Any]]

# The stream and event-id index are updated atomically. If the index points at an
# entry that disappeared after Redis recovery, the event is appended again.
ENSURE_EVENT_SCRIPT = """
local function valid_part(part)
  return part and (#part == 1 or string.sub(part, 1, 1) ~= '0')
    and (#part < 20 or (#part == 20 and part <= '18446744073709551615'))
end
local function valid_id(id)
  if #id > 41 then return false end
  local ms, seq = string.match(id, '^(%d+)%-(%d+)$')
  return valid_part(ms) and valid_part(seq)
end
local prior_id = redis.call('HGET', KEYS[2], ARGV[1])
-- A forced repair is conditional on the index still naming the skipped entry.
if prior_id and prior_id ~= ARGV[3] and valid_id(prior_id) then
  local entries = redis.call('XRANGE', KEYS[1], prior_id, prior_id, 'COUNT', 1)
  if #entries > 0 then
    local fields = entries[1][2]
    if #fields == 4 and fields[1] == 'event_id' and fields[2] == ARGV[1]
        and fields[3] == 'payload' and fields[4] == ARGV[2] then
      return prior_id
    end
  end
end
local stream_id = redis.call('XADD', KEYS[1], '*', 'event_id', ARGV[1], 'payload', ARGV[2])
redis.call('HSET', KEYS[2], ARGV[1], stream_id)
return stream_id
"""


def event_index_key() -> str:
    return f"{settings.redis_stream_key}:event-index"


def ensure_event_published(
    redis_client: Redis, event_id: str, payload: dict[str, Any], *, skipped_id: str | None = None,
) -> str:
    """Idempotently ensure an event ID exists in the untrimmed Redis stream."""
    if not isinstance(event_id, str) or not event_id.strip() or not isinstance(payload, dict) or payload.get("event_id") != event_id:
        raise ValueError("missing or inconsistent event identity")
    if skipped_id is not None:
        checked_id(skipped_id)
    encoded_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    stream_id = redis_client.eval(
        ENSURE_EVENT_SCRIPT,
        2,
        settings.redis_stream_key,
        event_index_key(),
        event_id,
        encoded_payload,
        *([skipped_id] if skipped_id else []),
    )
    return checked_id(stream_id)


class RedisUnavailable(RuntimeError):
    """Signals a Redis infrastructure failure and a need to back off."""


class AcknowledgementFailure(RuntimeError):
    """XADD may have succeeded, but PostgreSQL did not acknowledge the delivery."""


def make_redis_client() -> Redis:
    return create_redis_client()


def retry_delay(failure_count: int) -> float:
    return retry_backoff(settings.outbox_backoff_base_seconds, settings.outbox_backoff_max_seconds, failure_count)


def claim_pending_batch(batch_size: int | None = None) -> list[Claim]:
    """Lease a bounded set with PostgreSQL time and SKIP LOCKED row selection."""
    batch_size = batch_size or settings.outbox_batch_size
    max_attempts = settings.outbox_max_attempts
    claimed: list[Claim] = []
    with SessionLocal.begin() as db:
        server_now = db.scalar(select(func.clock_timestamp()))
        lease_until = server_now + timedelta(seconds=settings.outbox_lease_seconds)

        expired_rows = db.scalars(
            select(OutboxRecord)
            .where(
                OutboxRecord.status == "claimed",
                OutboxRecord.claimed_until <= server_now,
            )
            .order_by(OutboxRecord.claimed_until, OutboxRecord.id)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        ).all()
        for row in expired_rows:
            row.expired_claim_count += 1
            row.status = "claimed"
            row.claim_token = str(uuid.uuid4())
            row.claimed_until = lease_until
            claimed.append((row.id, row.event_id, row.claim_token, row.payload))

        remaining = batch_size - len(claimed)
        if remaining:
            pending_rows = db.scalars(
                select(OutboxRecord)
                .where(
                    OutboxRecord.status == "pending",
                    OutboxRecord.attempt_count < max_attempts,
                )
                .order_by(OutboxRecord.id)
                .limit(remaining)
                .with_for_update(skip_locked=True)
            ).all()
            for row in pending_rows:
                row.status = "claimed"
                row.claim_token = str(uuid.uuid4())
                row.claimed_until = lease_until
                claimed.append((row.id, row.event_id, row.claim_token, row.payload))
        # An earlier XADD may have succeeded before the publisher lost its lease.
        # Do not reset exhausted work when a pending/expired claim is retried.
        rows = {row.id: row for row in expired_rows}
        if remaining:
            rows.update((row.id, row) for row in pending_rows)
        terminal = terminal_letters(db, [claim[1] for claim in claimed])
        eligible = []
        for claim in claimed:
            record_id, event_id, _, payload = claim
            try:
                exhausted = terminal_match(terminal.get(event_id), event_id, payload)
            except ValidationError:
                exhausted = None  # Invalid envelopes are rejected before publication.
            if exhausted is None:
                eligible.append(claim)
            else:
                row = rows[record_id]
                row.status, row.last_error = "failed", EXHAUSTED
                row.claim_token = row.claimed_until = None
                logger.error("outbox_terminal_review record_id=%s", record_id)
    return eligible


def renew_claim(record_id: int, claim_token: str) -> bool:
    """Extend only a still-live claim, using PostgreSQL's wall clock."""
    with SessionLocal.begin() as db:
        server_now = db.scalar(select(func.clock_timestamp()))
        result = db.execute(
            update(OutboxRecord)
            .where(
                OutboxRecord.id == record_id,
                OutboxRecord.status == "claimed",
                OutboxRecord.claim_token == claim_token,
                OutboxRecord.claimed_until > func.clock_timestamp(),
            )
            .values(claimed_until=server_now + timedelta(seconds=settings.outbox_lease_seconds))
        )
        return result.rowcount == 1


def acknowledge_claim(record_id: int, claim_token: str) -> bool:
    with SessionLocal.begin() as db:
        result = db.execute(
            update(OutboxRecord)
            .where(
                OutboxRecord.id == record_id,
                OutboxRecord.status == "claimed",
                OutboxRecord.claim_token == claim_token,
                OutboxRecord.claimed_until > func.clock_timestamp(),
            )
            .values(
                status="published",
                published_at=func.clock_timestamp(),
                claim_token=None,
                claimed_until=None,
                last_error=None,
            )
        )
        return result.rowcount == 1


def release_claims(
    claims: list[tuple[int, str]],
    error: Exception | str,
    *,
    count_failure: bool = True,
) -> int:
    """Release current live claims; only record-specific failures use retry budget."""
    if not claims:
        return 0
    with SessionLocal.begin() as db:
        attempt_count = OutboxRecord.attempt_count + (1 if count_failure else 0)
        result = db.execute(
            update(OutboxRecord)
            .where(
                tuple_(OutboxRecord.id, OutboxRecord.claim_token).in_(claims),
                OutboxRecord.status == "claimed",
                OutboxRecord.claimed_until > func.clock_timestamp(),
            )
            .values(
                status=case(
                    (attempt_count >= settings.outbox_max_attempts, "failed"),
                    else_="pending",
                ),
                attempt_count=attempt_count,
                claim_token=None,
                claimed_until=None,
                last_error=type(error).__name__ if isinstance(error, Exception) else error[:4000],
            )
        )
        return result.rowcount


def release_claim(
    record_id: int,
    claim_token: str,
    error: Exception | str,
    *,
    count_failure: bool = True,
) -> bool:
    return release_claims([(record_id, claim_token)], error, count_failure=count_failure) == 1


def _release_safely(
    claims: list[Claim], error: Exception | str, *, count_failure: bool = False
) -> None:
    try:
        release_claims(
            [(record_id, token) for record_id, _event_id, token, _payload in claims],
            error,
            count_failure=count_failure,
        )
    except Exception:
        logger.error("Could not release claims; PostgreSQL lease expiry will recover them")


def publish_pending_batch(
    batch_size: int | None = None,
    *,
    redis_client: Redis | None = None,
    stop_event: threading.Event | None = None,
    shutdown_deadline: list[float | None] | None = None,
) -> int:
    if stop_event is not None and stop_event.is_set():
        return 0
    claims = claim_pending_batch(batch_size)
    if not claims:
        return 0
    if stop_event is not None and stop_event.is_set():
        _release_safely(claims, "publisher shutting down")
        return 0

    owns_client = redis_client is None
    redis_client = redis_client or make_redis_client()
    processed = 0
    try:
        for index, claim in enumerate(claims):
            record_id, event_id, token, payload = claim
            if stop_event is not None and stop_event.is_set():
                deadline = shutdown_deadline[0] if shutdown_deadline else None
                if deadline is not None and time.monotonic() >= deadline:
                    logger.warning("Shutdown deadline reached; leaving claims to expire")
                    break
                _release_safely(claims[index:], "publisher shutting down")
                break

            try:
                # Validate serializability before the Redis call so malformed
                # payloads consume the bounded poison-record retry budget.
                if not isinstance(event_id, str) or not event_id.strip() or not isinstance(payload, dict) or payload.get("event_id") != event_id:
                    raise ValueError("invalid event identity")
                json.dumps(payload, separators=(",", ":"), sort_keys=True)
            except (TypeError, ValueError) as exc:
                try:
                    release_claim(record_id, token, f"payload serialization failed: {type(exc).__name__}")
                except Exception as release_error:
                    _release_safely(claims[index:], f"could not record serialization failure: {type(release_error).__name__}")
                    raise AcknowledgementFailure("Outbox claim release failed") from None
                processed += 1
                continue

            # Renew just before each bounded Redis operation. The small configured batch
            # and socket/DB timeouts keep other claimed rows inside the lease window.
            try:
                if not renew_claim(record_id, token):
                    logger.warning("Claim expired before publishing record_id=%s", record_id)
                    _release_safely(claims[index + 1 :], "publisher lost claim before publish")
                    break
            except Exception as exc:
                _release_safely(claims[index:], f"claim renewal failed: {type(exc).__name__}")
                raise AcknowledgementFailure("Outbox claim operation failed") from None

            try:
                ensure_event_published(redis_client, event_id, payload)
            except (RedisConnectionError, RedisTimeoutError, RedisError) as exc:
                _release_safely(claims[index:], exc)
                logger.warning("Redis transport unavailable publishing record_id=%s; stopping batch", record_id)
                raise RedisUnavailable("Redis publish failed") from None
            except (OSError, EOFError) as exc:
                _release_safely(claims[index:], exc)
                logger.warning("Redis socket transport failed publishing record_id=%s; stopping batch", record_id)
                raise RedisUnavailable("Redis publish failed") from None
            except Exception as exc:
                _release_safely(claims[index:], exc)
                logger.error("Unclassified Redis publish failure for record_id=%s; stopping batch", record_id)
                raise RedisUnavailable("Redis publish failed") from None

            try:
                acknowledged = acknowledge_claim(record_id, token)
            except Exception as exc:
                _release_safely(claims[index:], f"acknowledgement failed after XADD: {type(exc).__name__}")
                raise AcknowledgementFailure("Outbox claim operation failed") from None

            if acknowledged:
                processed += 1
            else:
                logger.warning("Outbox acknowledgement rejected for stale claim record_id=%s", record_id)
                _release_safely(claims[index + 1 :], "publisher lost claim before acknowledgement")
                break

            if stop_event is not None and stop_event.is_set():
                deadline = shutdown_deadline[0] if shutdown_deadline else None
                if deadline is not None and time.monotonic() >= deadline:
                    logger.warning("Shutdown deadline reached; leaving claims to expire")
                else:
                    _release_safely(claims[index + 1 :], "publisher shutting down")
                break
        return processed
    finally:
        if owns_client:
            redis_client.close()


def _receipt_disposition():
    """NULL needs delivery. Failed evaluations require review, never automatic replay."""
    receipt = ProcessingReceipt
    return case(
        (receipt.id.is_(None), None),
        ((receipt.status == "processed")
         & receipt.evaluation_status.in_(("evaluated", "no_active_policy")), "processed"),
        (recoverable_mismatch_evidence().exists(), None),
        else_="review",
    )


def _valid_repair_source(
    event_id: str, payload: dict, source: VoiceEvent | None, *,
    record_id: int | None = None, message_id: str | None = None,
) -> bool:
    if source is None:
        reason = "missing_voice_event"
    else:
        try:
            candidate = CanonicalVoiceEvent.model_validate(payload)
            authoritative = canonical_event_from_db(source)
        except ValidationError:
            reason = "invalid_canonical_event"
        else:
            if isinstance(event_id, str) and event_id.strip() and candidate.event_id == event_id and same_canonical_event(candidate, authoritative):
                return True
            reason = "canonical_event_mismatch"
    logger.error(
        "outbox_integrity_review reason=%s record_id=%s stream_id=%s", reason, record_id, message_id,
        extra={"reason": reason, "record_id": record_id, "stream_message_id": message_id},
    )
    return False


def _repair_skipped_entry(client: Redis, event_id: str, payload: dict, message_id: str) -> bool:
    """Recheck durable outcomes after any concurrent XACK. False means review is required."""
    message_id = checked_id(message_id)
    group = settings.consumer_group_name
    cursor = next((g["last-delivered-id"] for g in client.xinfo_groups(settings.redis_stream_key)
                   if g["name"] == group), None)
    if cursor is None or tuple(map(int, checked_id(cursor).split("-"))) < tuple(map(int, message_id.split("-"))):
        return True  # A new group starts at 0-0. Unread entries need no repair.
    if client.xpending_range(settings.redis_stream_key, group, message_id, message_id, 1):
        return True  # XAUTOCLAIM owns pending recovery.
    with SessionLocal() as db:
        disposition = db.scalar(select(_receipt_disposition()).where(ProcessingReceipt.event_id == event_id))
        if disposition is not None:
            if disposition == "review":
                logger.error("outbox_receipt_requires_review record_stream_id=%s", message_id)
            return disposition == "processed"
        if terminal_match(terminal_letters(db, [event_id]).get(event_id), event_id, payload):
            logger.error("outbox_terminal_review record_stream_id=%s", message_id)
            return False
        source = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == event_id))
        if not _valid_repair_source(event_id, payload, source, message_id=message_id):
            return False
    replacement = ensure_event_published(client, event_id, payload, skipped_id=message_id)
    logger.warning("outbox_skipped_entry_repaired old_id=%s current_id=%s", message_id, replacement)
    return True


@dataclass
class ReconciliationStats:
    examined: int = 0
    reconciled: int = 0
    errors: int = 0


def reconcile_published_batch(
    redis_client: Redis,
    after_id: int = 0,
    batch_size: int | None = None,
    *,
    through_id: int | None = None,
    stats: ReconciliationStats | None = None,
    stop_event: threading.Event | None = None,
) -> tuple[int | None, int]:
    """Reconcile a bounded keyset page of PostgreSQL-published events.

    A missing or stale Redis index/stream entry is republished from PostgreSQL.
    A missing index with a surviving stream entry can create a duplicate; event
    consumers deduplicate by the stable event_id and processing receipt.
    """
    batch_size = batch_size or settings.outbox_reconcile_batch_size
    with SessionLocal() as db:
        query = (
            select(OutboxRecord.id, OutboxRecord.event_id, OutboxRecord.payload, _receipt_disposition(), VoiceEvent)
            .outerjoin(VoiceEvent, VoiceEvent.event_id == OutboxRecord.event_id)
            .outerjoin(ProcessingReceipt, ProcessingReceipt.event_id == OutboxRecord.event_id)
            .where(OutboxRecord.status == "published", OutboxRecord.id > after_id)
            .order_by(OutboxRecord.id)
            .limit(batch_size)
        )
        if through_id is not None:
            query = query.where(OutboxRecord.id <= through_id)
        rows = db.execute(query).all()
        terminal = terminal_letters(db, [row[1] for row in rows])
    if not rows:
        return None, 0
    reconciled = 0
    for record_id, event_id, payload, disposition, source in rows:
        if stop_event is not None and stop_event.is_set():
            return after_id, reconciled
        after_id = record_id
        if stats is not None:
            stats.examined += 1
        if not _valid_repair_source(event_id, payload, source, record_id=record_id):
            continue
        if terminal_match(terminal.get(event_id), event_id, payload):
            logger.error("outbox_terminal_review record_id=%s", record_id)
            continue
        if disposition == "review":
            logger.error("outbox_receipt_requires_review record_id=%s", record_id)
            continue
        try:
            stream_id = ensure_event_published(redis_client, event_id, payload)
            if disposition is None and not _repair_skipped_entry(redis_client, event_id, payload, stream_id):
                continue
        except (TypeError, ValueError, RedisError) as exc:
            if isinstance(exc, (RedisConnectionError, RedisTimeoutError)):
                raise
            if stats is not None:
                stats.errors += 1
            # A bad record must not permanently block the rest of the scan.
            logger.error("outbox_reconciliation_failed record_id=%s error=%s", record_id, type(exc).__name__)
        else:
            reconciled += 1
            if stats is not None:
                stats.reconciled += 1
    return int(after_id), reconciled


def log_outbox_health(redis_client: Redis) -> None:
    """Emit bounded operational counters; external monitoring alerts on these logs."""
    with SessionLocal() as db:
        status_rows = db.execute(
            select(OutboxRecord.status, func.count(), func.min(OutboxRecord.created_at))
            .group_by(OutboxRecord.status)
        ).all()
        expired_claims = db.scalar(
            select(func.count()).select_from(OutboxRecord).where(
                OutboxRecord.status == "claimed",
                OutboxRecord.claimed_until <= func.clock_timestamp(),
            )
        )
        oldest_unpublished = db.scalar(
            select(func.extract("epoch", func.clock_timestamp() - func.min(OutboxRecord.created_at)))
            .where(OutboxRecord.status.in_(("pending", "claimed")))
        )
        missing, oldest, unsuccessful = db.execute(
            select(
                func.count().filter(ProcessingReceipt.id.is_(None)),
                func.min(OutboxRecord.published_at).filter(ProcessingReceipt.id.is_(None)),
                func.count().filter(ProcessingReceipt.id.is_not(None)),
            )
            .outerjoin(ProcessingReceipt, ProcessingReceipt.event_id == OutboxRecord.event_id)
            .where(OutboxRecord.status == "published", _receipt_disposition().is_distinct_from("processed"))
        ).one()
        dead_receipts, failed_evaluations = db.execute(select(
            func.count().filter(ProcessingReceipt.status == "dead_lettered"),
            func.count().filter(ProcessingReceipt.evaluation_status == "failed"),
        )).one()
        mismatches, exhausted = db.execute(select(
            func.count().filter(ConsumerDeadLetter.error_class.in_(("canonical_event_mismatch", "event_id_payload_conflict"))),
            func.count().filter(ConsumerDeadLetter.error_class == EXHAUSTED),
        )).one()
    stream_length = None
    redis_error = False
    try:
        stream_length = redis_client.xlen(settings.redis_stream_key)
        pending = redis_client.xpending(settings.redis_stream_key, settings.consumer_group_name)
        pending_count = int(pending.get("pending", 0))
    except (RedisError, ValueError, TypeError):
        redis_error = True
        pending_count = None  # The consumer group may not exist before its first start.
    status_counts = {str(row[0]): int(row[1]) for row in status_rows}
    health = {
        "dead_lettered_receipts": dead_receipts,
        "failed_evaluation_receipts": failed_evaluations,
        "integrity_dead_letters_total": mismatches,
        "exhausted_dead_letters_total": exhausted,
        "redis_health_query_failed": redis_error,
        "pending_count": status_counts.get("pending", 0),
        "claimed_count": status_counts.get("claimed", 0),
        "failed_count": status_counts.get("failed", 0),
        "expired_claim_count": int(expired_claims or 0),
        "oldest_unpublished_age_seconds": float(oldest_unpublished) if oldest_unpublished is not None else None,
        "published_without_receipt": missing,
        "published_with_unsuccessful_receipt": unsuccessful,
        "oldest_missing_receipt_published_at": oldest.isoformat() if oldest else None,
        "redis_stream_length": int(stream_length) if stream_length is not None else None,
        "redis_consumer_pending_count": pending_count,
    }
    logger.log(
        logging.ERROR if health["failed_count"] or unsuccessful or redis_error else logging.INFO,
        "outbox_health_snapshot %s", json.dumps(health), extra=health,
    )


def _install_signal_handlers(stop_event: threading.Event):
    previous = {}
    shutdown_deadline: list[float | None] = [None]

    def request_shutdown(signum, _frame):
        logger.info("Received signal %s; stopping outbox publisher", signum)
        if shutdown_deadline[0] is None:
            shutdown_deadline[0] = time.monotonic() + settings.outbox_shutdown_timeout_seconds
        stop_event.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        previous[sig] = signal.signal(sig, request_shutdown)
    return previous, shutdown_deadline


def main(
    *,
    stop_event: threading.Event | None = None,
    redis_client: Redis | None = None,
    install_signals: bool = True,
) -> None:
    preflight_runtime_database()
    stop_event = stop_event or threading.Event()
    client = redis_client or make_redis_client()
    owns_client = redis_client is None
    if install_signals:
        previous_handlers, shutdown_deadline = _install_signal_handlers(stop_event)
    else:
        previous_handlers, shutdown_deadline = {}, [None]
    consecutive_failures = 0
    reconcile_cursor = 0
    cycle_end = None
    next_reconcile_at = 0.0
    next_health_at = 0.0
    stats = ReconciliationStats()
    try:
        while not stop_event.is_set():
            try:
                count = publish_pending_batch(
                    redis_client=client,
                    stop_event=stop_event,
                    shutdown_deadline=shutdown_deadline,
                )
                now_monotonic = time.monotonic()
                if now_monotonic >= next_reconcile_at:
                    try:
                        # Bound the cycle even when inserts outpace the scanner.
                        if cycle_end is None:
                            with SessionLocal() as db:
                                cycle_end = db.scalar(select(func.max(OutboxRecord.id))) or 0
                        next_cursor, reconciled = reconcile_published_batch(
                            client, reconcile_cursor, through_id=cycle_end, stop_event=stop_event, stats=stats,
                        )
                        if next_cursor is None:
                            cycle_end = None
                            reconcile_cursor = 0
                            next_reconcile_at = now_monotonic + settings.outbox_reconcile_interval_seconds
                            rejected = stats.examined - stats.reconciled
                            logger.log(
                                logging.ERROR if rejected or stats.errors else logging.INFO,
                                "outbox_reconciliation_cycle_%s examined=%d reconciled=%d unsuccessful=%d errors=%d",
                                "incomplete" if rejected or stats.errors else "complete",
                                stats.examined, stats.reconciled, rejected, stats.errors,
                            )
                            stats = ReconciliationStats()
                        else:
                            reconcile_cursor = next_cursor
                            logger.info(
                                "outbox_reconciliation_page_complete",
                                extra={"reconciled_count": reconciled, "cursor": reconcile_cursor},
                            )
                    except Exception:
                        stats.errors += 1
                        logger.error("Outbox reconciliation failed; retrying on the next poll")
                        next_reconcile_at = now_monotonic + min(
                            settings.outbox_poll_interval_seconds * 2,
                            settings.outbox_reconcile_interval_seconds,
                        )
                if now_monotonic >= next_health_at:
                    try:
                        log_outbox_health(client)
                    except Exception:
                        logger.error("Outbox health snapshot failed")
                    next_health_at = now_monotonic + settings.outbox_health_log_interval_seconds
                consecutive_failures = 0
            except Exception:
                consecutive_failures += 1
                delay = retry_delay(consecutive_failures)
                logger.error("Outbox publisher iteration failed; retrying in %.1fs", delay)
                stop_event.wait(delay)
                continue

            if count < settings.outbox_batch_size:
                stop_event.wait(settings.outbox_poll_interval_seconds)
    finally:
        for sig, handler in previous_handlers.items():
            signal.signal(sig, handler)
        try:
            if owns_client:
                client.close()
        finally:
            engine.dispose()


if __name__ == "__main__":
    logging.basicConfig(level=settings.log_level)
    main()
