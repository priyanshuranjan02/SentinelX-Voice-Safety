import json
import logging
import signal
import threading
import time
import uuid
from datetime import timedelta
from typing import Any

from redis import Redis
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import RedisError, TimeoutError as RedisTimeoutError
from sqlalchemy import case, func, select, tuple_, update

from src.core.config import settings
from src.core.redis_client import create_redis_client
from src.db.models import OutboxRecord
from src.db.runtime_preflight import preflight_runtime_database
from src.db.session import SessionLocal, engine

logger = logging.getLogger(__name__)
Claim = tuple[int, str, str, dict[str, Any]]

# The stream and event-id index are updated atomically. If the index points at an
# entry that disappeared after Redis recovery, the event is appended again.
ENSURE_EVENT_SCRIPT = """
local prior_id = redis.call('HGET', KEYS[2], ARGV[1])
if prior_id then
  local entries = redis.call('XRANGE', KEYS[1], prior_id, prior_id, 'COUNT', 1)
  if #entries > 0 then
    local fields = entries[1][2]
    for i = 1, #fields, 2 do
      if fields[i] == 'event_id' and fields[i + 1] == ARGV[1] then
        return prior_id
      end
    end
  end
end
local stream_id = redis.call('XADD', KEYS[1], '*', 'event_id', ARGV[1], 'payload', ARGV[2])
redis.call('HSET', KEYS[2], ARGV[1], stream_id)
return stream_id
"""


def event_index_key() -> str:
    return f"{settings.redis_stream_key}:event-index"


def ensure_event_published(redis_client: Redis, event_id: str, payload: dict[str, Any]) -> str:
    """Idempotently ensure an event ID exists in the untrimmed Redis stream."""
    encoded_payload = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    stream_id = redis_client.eval(
        ENSURE_EVENT_SCRIPT,
        2,
        settings.redis_stream_key,
        event_index_key(),
        event_id,
        encoded_payload,
    )
    return stream_id.decode() if isinstance(stream_id, bytes) else str(stream_id)


class RedisUnavailable(RuntimeError):
    """Signals a Redis infrastructure failure and a need to back off."""


class AcknowledgementFailure(RuntimeError):
    """XADD may have succeeded, but PostgreSQL did not acknowledge the delivery."""


def make_redis_client() -> Redis:
    return create_redis_client()


def retry_delay(failure_count: int) -> float:
    exponent = max(0, failure_count - 1)
    return min(
        settings.outbox_backoff_base_seconds * (2**exponent),
        settings.outbox_backoff_max_seconds,
    )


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
    return claimed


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
                last_error=str(error)[:4000],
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
        logger.exception("Could not release claims; PostgreSQL lease expiry will recover them")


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
                json.dumps(payload, separators=(",", ":"), sort_keys=True)
            except (TypeError, ValueError) as exc:
                try:
                    release_claim(record_id, token, f"payload serialization failed: {exc}")
                except Exception as release_error:
                    _release_safely(claims[index:], f"could not record serialization failure: {release_error}")
                    raise AcknowledgementFailure(str(release_error)) from release_error
                processed += 1
                continue

            # Renew just before each bounded Redis operation. The small configured batch
            # and socket/DB timeouts keep other claimed rows inside the lease window.
            try:
                if not renew_claim(record_id, token):
                    logger.warning("Claim expired before publishing %s", event_id)
                    _release_safely(claims[index + 1 :], "publisher lost claim before publish")
                    break
            except Exception as exc:
                _release_safely(claims[index:], f"claim renewal failed: {exc}")
                raise AcknowledgementFailure(str(exc)) from exc

            try:
                ensure_event_published(redis_client, event_id, payload)
            except (RedisConnectionError, RedisTimeoutError, RedisError) as exc:
                _release_safely(claims[index:], exc)
                logger.warning("Redis transport unavailable publishing %s; stopping batch", event_id)
                raise RedisUnavailable(str(exc)) from exc
            except (OSError, EOFError) as exc:
                _release_safely(claims[index:], exc)
                logger.warning("Redis socket transport failed publishing %s; stopping batch", event_id)
                raise RedisUnavailable(str(exc)) from exc
            except Exception as exc:
                _release_safely(claims[index:], exc)
                logger.exception("Unclassified Redis publish failure for %s; stopping batch", event_id)
                raise RedisUnavailable(str(exc)) from exc

            try:
                acknowledged = acknowledge_claim(record_id, token)
            except Exception as exc:
                _release_safely(claims[index:], f"acknowledgement failed after XADD: {exc}")
                raise AcknowledgementFailure(str(exc)) from exc

            if acknowledged:
                processed += 1
            else:
                logger.warning("Outbox acknowledgement rejected for stale claim %s", event_id)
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


def reconcile_published_batch(
    redis_client: Redis,
    after_id: int = 0,
    batch_size: int | None = None,
) -> tuple[int | None, int]:
    """Reconcile a bounded keyset page of PostgreSQL-published events.

    A missing or stale Redis index/stream entry is republished from PostgreSQL.
    A missing index with a surviving stream entry can create a duplicate; event
    consumers deduplicate by the stable event_id and processing receipt.
    """
    batch_size = batch_size or settings.outbox_reconcile_batch_size
    with SessionLocal() as db:
        rows = db.execute(
            select(OutboxRecord.id, OutboxRecord.event_id, OutboxRecord.payload)
            .where(OutboxRecord.status == "published", OutboxRecord.id > after_id)
            .order_by(OutboxRecord.id)
            .limit(batch_size)
        ).all()
    if not rows:
        return None, 0
    for record_id, event_id, payload in rows:
        ensure_event_published(redis_client, event_id, payload)
        logger.info(
            "outbox_reconciled_event",
            extra={"outbox_event": "reconciled", "record_id": record_id, "event_id": event_id},
        )
    return int(rows[-1].id), len(rows)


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
    stream_length = redis_client.xlen(settings.redis_stream_key)
    try:
        pending = redis_client.xpending(settings.redis_stream_key, settings.consumer_group_name)
        pending_count = int(pending.get("pending", 0))
    except RedisError:
        pending_count = None  # The consumer group may not exist before its first start.
    status_counts = {str(row[0]): int(row[1]) for row in status_rows}
    health = {
        "pending_count": status_counts.get("pending", 0),
        "claimed_count": status_counts.get("claimed", 0),
        "failed_count": status_counts.get("failed", 0),
        "expired_claim_count": int(expired_claims or 0),
        "oldest_unpublished_age_seconds": float(oldest_unpublished) if oldest_unpublished is not None else None,
        "redis_stream_length": int(stream_length),
        "redis_consumer_pending_count": pending_count,
    }
    logger.log(logging.ERROR if health["failed_count"] else logging.INFO, "outbox_health_snapshot", extra=health)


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
    next_reconcile_at = 0.0
    next_health_at = 0.0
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
                        next_cursor, reconciled = reconcile_published_batch(client, reconcile_cursor)
                        if next_cursor is None:
                            reconcile_cursor = 0
                            next_reconcile_at = now_monotonic + settings.outbox_reconcile_interval_seconds
                            logger.info("outbox_reconciliation_cycle_complete")
                        else:
                            reconcile_cursor = next_cursor
                            logger.info(
                                "outbox_reconciliation_page_complete",
                                extra={"reconciled_count": reconciled, "cursor": reconcile_cursor},
                            )
                    except Exception:
                        logger.exception("Outbox reconciliation failed; retrying on the next poll")
                        next_reconcile_at = now_monotonic + min(
                            settings.outbox_poll_interval_seconds * 2,
                            settings.outbox_reconcile_interval_seconds,
                        )
                if now_monotonic >= next_health_at:
                    try:
                        log_outbox_health(client)
                    except Exception:
                        logger.exception("Outbox health snapshot failed")
                    next_health_at = now_monotonic + settings.outbox_health_log_interval_seconds
                consecutive_failures = 0
            except Exception:
                consecutive_failures += 1
                delay = retry_delay(consecutive_failures)
                logger.exception("Outbox publisher iteration failed; retrying in %.1fs", delay)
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
