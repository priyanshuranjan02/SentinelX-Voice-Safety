"""Opt-in tests for PostgreSQL locking and outbox state transitions.

Set TEST_DATABASE_URL to a disposable PostgreSQL database to run these tests.
"""

import os
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
import pytest
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from src.db.base import Base
from src.db.models import OutboxRecord
from src.workers import outbox_publisher as publisher
from src.core.config import settings
from postgres_test_support import install_test_search_path, validate_test_database_url

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
ALLOW_NONDISPOSABLE_TEST_DATABASE = os.getenv("ALLOW_NONDISPOSABLE_TEST_DATABASE") == "1"
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="requires an explicit disposable PostgreSQL database via TEST_DATABASE_URL",
)


@pytest.fixture
def postgres_outbox(monkeypatch):
    database_url = validate_test_database_url(
        TEST_DATABASE_URL,
        settings.database_url,
        allow_nondisposable=ALLOW_NONDISPOSABLE_TEST_DATABASE,
        required_database="sentinelx_test",
    )
    admin_engine = create_engine(database_url)
    schema = f"sentinelx_test_{uuid.uuid4().hex}"
    schema_created = False
    test_engine = None
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        schema_created = True
        test_engine = create_engine(database_url)
        install_test_search_path(test_engine, schema)
        Base.metadata.create_all(test_engine)
        sessions = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
        monkeypatch.setattr(publisher, "SessionLocal", sessions)
        monkeypatch.setattr(publisher.settings, "outbox_max_attempts", 3)
        yield sessions, schema
    finally:
        if test_engine is not None:
            test_engine.dispose()
        if schema_created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def insert_event(sessions, event_id):
    with sessions.begin() as db:
        row = OutboxRecord(event_id=event_id, payload={"event_id": event_id})
        db.add(row)
        db.flush()
        record_id = row.id
    return record_id


def get_event(sessions, event_id):
    with sessions.begin() as db:
        row = db.scalar(select(OutboxRecord).where(OutboxRecord.event_id == event_id))
        return (
            row.status,
            row.attempt_count,
            row.expired_claim_count,
            row.last_error,
            row.claim_token,
            row.claimed_until,
        )


def test_raw_sql_search_path_excludes_public(postgres_outbox):
    sessions, schema = postgres_outbox
    with sessions.begin() as db:
        current_schema = db.scalar(text("SELECT current_schema()"))
        active_schemas = db.scalar(text("SELECT current_schemas(false)"))
    assert current_schema == schema
    assert active_schemas == [schema]


def test_postgres_concurrent_claimers_do_not_claim_same_row(postgres_outbox):
    postgres_outbox, _schema = postgres_outbox
    event_id = f"concurrent-{uuid.uuid4().hex}"
    record_id = insert_event(postgres_outbox, event_id)
    with postgres_outbox.begin() as db:
        db.execute(
            text(
                "UPDATE outbox_records SET status='claimed', claim_token='expired-token', "
                "claimed_until=clock_timestamp() - interval '1 second' WHERE id=:id"
            ),
            {"id": record_id},
        )
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: publisher.claim_pending_batch(1), range(2)))
    claims = [claim for batch in results for claim in batch]
    assert len(claims) == 1
    assert claims[0][1] == event_id
    status, attempt_count, expired_count, _error, _token, claimed_until = get_event(postgres_outbox, event_id)
    assert status == "claimed" and attempt_count == 0 and expired_count == 1
    with postgres_outbox.begin() as db:
        server_now = db.scalar(text("SELECT clock_timestamp()"))
    assert claimed_until > server_now


def test_postgres_poison_record_dead_letters_and_newer_event_is_claimed(postgres_outbox):
    postgres_outbox, _schema = postgres_outbox
    poison_id = f"poison-{uuid.uuid4().hex}"
    insert_event(postgres_outbox, poison_id)
    for _ in range(publisher.settings.outbox_max_attempts):
        claim = publisher.claim_pending_batch(1)[0]
        assert claim[1] == poison_id
        assert publisher.release_claim(claim[0], claim[2], "invalid event payload")

    status, attempt_count, _expired, last_error, _token, _until = get_event(postgres_outbox, poison_id)
    assert status == "failed"
    assert attempt_count == publisher.settings.outbox_max_attempts
    assert last_error == "invalid event payload"

    newer_id = f"newer-{uuid.uuid4().hex}"
    insert_event(postgres_outbox, newer_id)
    assert publisher.claim_pending_batch(1)[0][1] == newer_id


def test_postgres_stale_publisher_cannot_ack_or_release_live_claim(postgres_outbox):
    postgres_outbox, _schema = postgres_outbox
    event_id = f"stale-{uuid.uuid4().hex}"
    record_id = insert_event(postgres_outbox, event_id)
    current = publisher.claim_pending_batch(1)[0]
    assert current[0] == record_id
    assert publisher.acknowledge_claim(record_id, "stale-token") is False
    assert publisher.release_claim(record_id, "stale-token", "late failure") is False
    status, _attempt_count, _expired, _error, token, claimed_until = get_event(postgres_outbox, event_id)
    assert status == "claimed" and token == current[2]
    with postgres_outbox() as db:
        database_now = db.scalar(select(func.clock_timestamp()))
    assert claimed_until > database_now


def test_postgres_expired_ack_rejected_and_safe_release_does_not_spend_retry(postgres_outbox):
    postgres_outbox, _schema = postgres_outbox
    event_id = f"expiry-{uuid.uuid4().hex}"
    record_id = insert_event(postgres_outbox, event_id)
    claim = publisher.claim_pending_batch(1)[0]
    with postgres_outbox.begin() as db:
        db.execute(
            text("UPDATE outbox_records SET claimed_until=clock_timestamp()-interval '1 second' WHERE id=:id"),
            {"id": record_id},
        )
    assert publisher.acknowledge_claim(record_id, claim[2]) is False
    refreshed = publisher.claim_pending_batch(1)[0]
    assert refreshed[2] != claim[2]
    assert publisher.release_claim(record_id, refreshed[2], "temporary stop", count_failure=False)
    status, attempts, expired, _error, token, deadline = get_event(postgres_outbox, event_id)
    assert status == "pending" and attempts == 0 and expired == 1
    assert token is None and deadline is None


def test_postgres_large_backlog_uses_bounded_partial_index_query(postgres_outbox):
    postgres_outbox, _schema = postgres_outbox
    with postgres_outbox.begin() as db:
        db.execute(
            text(
                "INSERT INTO outbox_records (event_id,payload,created_at,status,attempt_count,expired_claim_count) "
                "SELECT 'bulk-' || n, '{}'::jsonb, clock_timestamp(), 'pending', 0, 0 "
                "FROM generate_series(1,3000) n"
            )
        )
        db.execute(text("ANALYZE outbox_records"))
        db.execute(text("SET LOCAL enable_seqscan=off"))
        plan = db.execute(
            text(
                "EXPLAIN SELECT id FROM outbox_records WHERE status='pending' AND attempt_count < 8 "
                "ORDER BY id LIMIT 5 FOR UPDATE SKIP LOCKED"
            )
        ).scalars().all()
    assert any("ix_outbox_pending_id" in line for line in plan)


def test_postgres_slow_redis_operation_renews_live_lease(postgres_outbox, monkeypatch):
    postgres_outbox, _schema = postgres_outbox
    event_id = f"slow-{uuid.uuid4().hex}"
    insert_event(postgres_outbox, event_id)
    monkeypatch.setattr(publisher.settings, "outbox_lease_seconds", 1)
    monkeypatch.setattr(publisher.settings, "outbox_batch_size", 1)
    original_claim = publisher.claim_pending_batch

    def short_initial_lease(batch_size=None):
        claims = original_claim(batch_size)
        monkeypatch.setattr(publisher.settings, "outbox_lease_seconds", 3)
        return claims

    monkeypatch.setattr(publisher, "claim_pending_batch", short_initial_lease)

    class SlowRedis:
        def xadd(self, *_args, **_kwargs):
            # Longer than the original lease, while the renewal grants enough time.
            time.sleep(1.1)
            competing = publisher.claim_pending_batch(1)
            assert competing == []
        def close(self):
            pass

    assert publisher.publish_pending_batch(redis_client=SlowRedis()) == 1
    assert get_event(postgres_outbox, event_id)[0] == "published"
