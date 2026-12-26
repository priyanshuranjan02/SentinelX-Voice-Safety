"""Opt-in tests for PostgreSQL locking and outbox state transitions.

Set TEST_DATABASE_URL to a disposable PostgreSQL database to run these tests.
"""

import json
import multiprocessing
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
import pytest
from redis import Redis
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from src.db.base import Base
from src.db.models import (
    ConversationEvaluationReplay,
    ConsumerDeadLetter,
    EvaluationRun,
    OutboxRecord,
    ProcessingReceipt,
    VoiceEvent,
)
from src.schemas.events import CanonicalVoiceEvent
from src.workers import outbox_publisher as publisher
from src.workers.event_consumer import ConsumerCounters, _process_and_ack, ensure_consumer_group
from src.workers import event_consumer
from src.core.config import settings
from src.policies.registry import activate_policy_version, create_policy_draft
from src.policies.templates import policy_templates
from postgres_test_support import install_test_search_path, validate_test_database_url

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
TEST_REDIS_URL = os.getenv("TEST_REDIS_URL")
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


def _publisher_child_pause_before_ack(schema, stream, checkpoint, allow_ack):
    """Run the real publisher path, blocking only at its PostgreSQL ack call."""
    from redis import Redis
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from postgres_test_support import install_test_search_path, validate_test_database_url
    from src.core.config import settings as child_settings
    from src.workers import outbox_publisher as child_publisher

    database_url = validate_test_database_url(
        os.getenv("TEST_DATABASE_URL"), child_settings.database_url, required_database="sentinelx_test"
    )
    redis_url = os.environ["TEST_REDIS_URL"]
    engine = create_engine(
        database_url,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=15000 -c lock_timeout=5000"},
    )
    install_test_search_path(engine, schema)
    child_publisher.SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    child_settings.redis_stream_key = stream
    child_settings.outbox_batch_size = 1
    child_settings.outbox_lease_seconds = 5
    client = Redis.from_url(redis_url, decode_responses=True, socket_timeout=3)
    real_acknowledge = child_publisher.acknowledge_claim

    def pause_before_ack(record_id, claim_token):
        checkpoint.send({
            "kind": "post_xadd_pre_acknowledge",
            "record_id": record_id,
            "claim_token": claim_token,
        })
        if not allow_ack.wait(timeout=60):
            raise TimeoutError("test parent did not release the PostgreSQL acknowledgement checkpoint")
        return real_acknowledge(record_id, claim_token)

    child_publisher.acknowledge_claim = pause_before_ack
    try:
        child_publisher.publish_pending_batch(batch_size=1, redis_client=client)
    except BaseException as exc:
        # Avoid printing exception text or connection details from the child.
        try:
            checkpoint.send({"kind": "child_error", "error_class": type(exc).__name__})
        except (BrokenPipeError, EOFError, OSError):
            pass
    finally:
        client.close()
        engine.dispose()
        checkpoint.close()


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
        def eval(self, *_args, **_kwargs):
            # Longer than the original lease, while the renewal grants enough time.
            time.sleep(1.1)
            competing = publisher.claim_pending_batch(1)
            assert competing == []
            return "1-0"
        def close(self):
            pass

    assert publisher.publish_pending_batch(redis_client=SlowRedis()) == 1
    assert get_event(postgres_outbox, event_id)[0] == "published"


def test_sigkill_after_redis_append_before_outbox_ack_is_recoverable(postgres_outbox, monkeypatch):
    if not TEST_REDIS_URL:
        pytest.skip("requires TEST_REDIS_URL for dedicated H4 Redis DB 15")
    redis_parts = urlsplit(TEST_REDIS_URL)
    assert (redis_parts.hostname, redis_parts.port, redis_parts.path.rstrip("/")) == (
        "127.0.0.1", 56380, "/15",
    ), "publisher SIGKILL integration requires the dedicated H4 Redis service at 127.0.0.1:56380/15"

    sessions, schema = postgres_outbox
    event_id = f"publisher-sigkill-{uuid.uuid4().hex}"
    stream = f"sentinelx:test:publisher-sigkill:{uuid.uuid4().hex}"
    group = f"publisher-sigkill-group-{uuid.uuid4().hex}"
    monkeypatch.setattr(publisher.settings, "redis_stream_key", stream)
    monkeypatch.setattr(publisher.settings, "consumer_group_name", group)
    monkeypatch.setattr(publisher.settings, "outbox_batch_size", 1)
    monkeypatch.setattr(publisher.settings, "outbox_lease_seconds", 5)

    now = datetime.now(timezone.utc)
    event = CanonicalVoiceEvent(
        event_id=event_id,
        tenant_id=f"tenant-{event_id}",
        conversation_id=f"conversation-{event_id}",
        agent_id="publisher-sigkill-agent",
        sequence_no=1,
        speaker="agent",
        text="publisher crash-window test event",
        occurred_at=now,
        received_at=now,
    )
    payload = event.model_dump(mode="json")
    policy_id = f"policy-{uuid.uuid4().hex}"
    with sessions.begin() as db:
        db.add(VoiceEvent(**event.model_dump()))
        db.add(OutboxRecord(event_id=event_id, payload=payload))
    template = policy_templates()[0]
    with sessions.begin() as db:
        draft = create_policy_draft(
            db,
            tenant_id=event.tenant_id,
            owner_id="publisher-sigkill-owner",
            draft=template.model_copy(update={"policy_id": policy_id}),
        )
        activate_policy_version(
            db,
            tenant_id=event.tenant_id,
            policy_id=policy_id,
            version=draft.version,
            approved_by="publisher-sigkill-reviewer",
            approval_reference=f"publisher-sigkill-{uuid.uuid4().hex}",
            approved_at=now,
        )

    client = Redis.from_url(TEST_REDIS_URL, decode_responses=True, socket_timeout=3)
    context = multiprocessing.get_context("spawn")
    parent_checkpoint, child_checkpoint = context.Pipe(duplex=False)
    allow_ack = context.Event()
    child = context.Process(
        target=_publisher_child_pause_before_ack,
        args=(schema, stream, child_checkpoint, allow_ack),
    )
    child_started = False
    index_key = publisher.event_index_key()
    try:
        child.start()
        child_started = True
        child_checkpoint.close()
        assert parent_checkpoint.poll(30), "publisher child did not reach the post-XADD acknowledgement checkpoint"
        checkpoint = parent_checkpoint.recv()
        assert checkpoint["kind"] == "post_xadd_pre_acknowledge", checkpoint.get("kind")

        first_entries = client.xrange(stream)
        assert len(first_entries) == 1
        first_message_id, first_fields = first_entries[0]
        assert first_fields["event_id"] == event_id
        assert json.loads(first_fields["payload"]) == payload
        with sessions() as db:
            row = db.scalar(select(OutboxRecord).where(OutboxRecord.event_id == event_id))
            assert row is not None
            assert row.id == checkpoint["record_id"]
            assert row.status == "claimed"
            assert row.claim_token == checkpoint["claim_token"]
            assert row.claimed_until > db.scalar(select(func.clock_timestamp()))

        os.kill(child.pid, signal.SIGKILL)
        child.join(timeout=10)
        assert child.exitcode == -signal.SIGKILL, "publisher child was not terminated by SIGKILL"
        with sessions() as db:
            row = db.scalar(select(OutboxRecord).where(OutboxRecord.event_id == event_id))
            assert row is not None and row.status == "claimed"
            assert row.claim_token == checkpoint["claim_token"]
            assert row.attempt_count == 0

        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            with sessions() as db:
                expired = db.scalar(select(
                    OutboxRecord.claimed_until <= func.clock_timestamp()
                ).where(OutboxRecord.event_id == event_id))
            if expired:
                break
            time.sleep(0.05)
        assert expired, "publisher lease did not expire after child termination"

        # This is the real publisher retry path. Its Lua index keeps the existing
        # XADD idempotent when Redis retained the first append and index together.
        assert publisher.publish_pending_batch(batch_size=1, redis_client=client) == 1
        assert get_event(sessions, event_id)[0] == "published"
        assert len(client.xrange(stream)) == 1

        # Exercise the duplicate-delivery case allowed by at-least-once delivery.
        # This test-owned stream is unique; the duplicate is never added to a shared key.
        duplicate_id = client.xadd(stream, first_fields)
        ensure_consumer_group(client)
        entries = client.xreadgroup(group, "publisher-sigkill-consumer", {stream: ">"}, count=10)
        deliveries = entries[0][1] if entries else []
        assert {message_id for message_id, _fields in deliveries} == {first_message_id, duplicate_id}
        counters = ConsumerCounters()
        for message_id, fields in deliveries:
            _process_and_ack(client, sessions, message_id, fields, counters)

        assert client.xpending(stream, group)["pending"] == 0
        with sessions() as db:
            assert db.scalar(select(func.count()).select_from(ProcessingReceipt).where(
                ProcessingReceipt.event_id == event_id
            )) == 1
            assert db.scalar(select(func.count()).select_from(EvaluationRun).where(
                EvaluationRun.event_id == event_id
            )) == 1
            receipt = db.scalar(select(ProcessingReceipt).where(ProcessingReceipt.event_id == event_id))
            assert receipt is not None and receipt.attempt_count == 2
            assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay).where(
                ConversationEvaluationReplay.tenant_id == event.tenant_id
            )) == 0
    finally:
        if child_started:
            if child.is_alive():
                os.kill(child.pid, signal.SIGKILL)
            child.join(timeout=10)
            if child.is_alive():
                raise RuntimeError("SIGKILLed publisher child could not be reaped")
        parent_checkpoint.close()
        child_checkpoint.close()
        client.delete(stream, index_key)
        client.close()


def test_postgres_published_outbox_reconciles_missing_redis_entry(postgres_outbox, monkeypatch):
    if not TEST_REDIS_URL:
        pytest.skip("requires TEST_REDIS_URL targeting disposable Redis DB 15")
    assert urlsplit(TEST_REDIS_URL).path.rstrip("/") == "/15", "TEST_REDIS_URL must use Redis DB 15"
    sessions, _schema = postgres_outbox
    event_id = f"reconcile-{uuid.uuid4().hex}"
    now = datetime.now(timezone.utc)
    event = CanonicalVoiceEvent(
        event_id=event_id, tenant_id="t", conversation_id="c", agent_id="agent", sequence_no=1,
        speaker="agent", text="canonical", occurred_at=now, received_at=now,
    )
    payload = event.model_dump(mode="json")
    with sessions.begin() as db:
        # Both invalid rows precede the valid record on every reconciliation page.
        for sequence in (2, 3):
            candidate = event.model_copy(update={"event_id": f"{event_id}-{sequence}", "sequence_no": sequence})
            if sequence == 3:
                db.add(VoiceEvent(**candidate.model_dump()))
            db.add(OutboxRecord(
                event_id=candidate.event_id, payload={**candidate.model_dump(mode="json"), "text": "corrupt"},
                status="published", published_at=func.now(),
            ))
        db.flush()
        db.add(VoiceEvent(**event.model_dump()))
        row = OutboxRecord(
            event_id=event_id, payload=payload,
            status="published", published_at=func.now(),
        )
        db.add(row)
        db.flush()
        record_id = row.id

    client = Redis.from_url(TEST_REDIS_URL, decode_responses=True, socket_timeout=2)
    stream = f"sentinelx:test:outbox-reconcile:{uuid.uuid4().hex}"
    monkeypatch.setattr(publisher.settings, "redis_stream_key", stream)
    index = publisher.event_index_key()
    try:
        original_id = publisher.ensure_event_published(client, event_id, payload)
        client.xdel(stream, original_id)
        cursor, count = publisher.reconcile_published_batch(client, after_id=0, batch_size=10)
        assert cursor == record_id and count == 1
        entries = client.xrange(stream)
        assert len(entries) == 1 and entries[0][1]["event_id"] == event_id
        assert entries[0][0] != original_id

        # Simulate complete loss of both Redis delivery keys after PostgreSQL
        # already marked the outbox row published. Reconciliation must rebuild
        # the stream/index pair from the retained outbox record.
        client.delete(stream, index)
        cursor, count = publisher.reconcile_published_batch(client, after_id=0, batch_size=10)
        assert cursor == record_id and count == 1
        rebuilt = client.xrange(stream)
        assert len(rebuilt) == 1 and rebuilt[0][1]["event_id"] == event_id
        assert publisher.ensure_event_published(client, event_id, payload) == rebuilt[0][0]
        group = settings.consumer_group_name
        client.xgroup_create(stream, group, id="$")
        publisher.reconcile_published_batch(client)
        assert client.xlen(stream) == 2
        recovered = client.xreadgroup(group, "test", {stream: ">"})
        assert recovered[0][1][0][1]["event_id"] == event_id
        publisher.reconcile_published_batch(client)
        assert client.xlen(stream) == 2  # Pending work remains with the consumer.
    finally:
        client.delete(stream, index)
        client.close()


def test_rdb_snapshot_restore_reconciles_disposable_postgres_delivery_state(postgres_outbox, monkeypatch):
    """Exercise RDB restore only; this is not production AOF backup validation.

    A dedicated redis-server process and temporary persistence directory keep
    the snapshot/restore operation isolated from shared Redis and Task012.
    """
    redis_server = shutil.which("redis-server")
    if redis_server is None:
        pytest.skip("requires a local redis-server executable for isolated RDB restore")

    sessions, _schema = postgres_outbox
    stream = f"sentinelx:test:rdb-restore:{uuid.uuid4().hex}"
    dead_stream = f"{stream}:dead"
    group = f"rdb-restore-group-{uuid.uuid4().hex}"
    tenant_id = f"rdb-tenant-{uuid.uuid4().hex}"
    event_ids = {
        name: f"rdb-{name}-{uuid.uuid4().hex}"
        for name in ("processed", "terminal", "corrupted_copy")
    }
    now = datetime.now(timezone.utc)
    events = {
        name: CanonicalVoiceEvent(
            event_id=event_id,
            tenant_id=tenant_id,
            conversation_id=f"conversation-{name}-{uuid.uuid4().hex}",
            agent_id="rdb-restore-agent",
            sequence_no=1,
            speaker="agent",
            text=f"RDB restore test content for {name}",
            occurred_at=now,
            received_at=now,
        )
        for name, event_id in event_ids.items()
    }

    monkeypatch.setattr(settings, "redis_stream_key", stream)
    monkeypatch.setattr(settings, "consumer_dead_letter_stream", dead_stream)
    monkeypatch.setattr(settings, "consumer_group_name", group)
    monkeypatch.setattr(settings, "consumer_max_attempts", 1)
    monkeypatch.setattr(settings, "consumer_claim_idle_ms", 0)
    monkeypatch.setattr(publisher.settings, "redis_stream_key", stream)
    monkeypatch.setattr(publisher.settings, "outbox_max_attempts", 3)
    policy_id = f"rdb-policy-{uuid.uuid4().hex}"
    template = policy_templates()[0]
    with sessions.begin() as db:
        for event in events.values():
            db.add(VoiceEvent(**event.model_dump()))
            db.add(OutboxRecord(event_id=event.event_id, payload=event.model_dump(mode="json")))
    with sessions.begin() as db:
        draft = create_policy_draft(
            db,
            tenant_id=tenant_id,
            owner_id="rdb-restore-test-owner",
            draft=template.model_copy(update={"policy_id": policy_id}),
        )
        activate_policy_version(
            db,
            tenant_id=tenant_id,
            policy_id=policy_id,
            version=draft.version,
            approved_by="rdb-restore-test-reviewer",
            approval_reference=f"rdb-restore-{uuid.uuid4().hex}",
            approved_at=now,
        )

    # Bind only to loopback and an ephemeral port. This process owns the only
    # persistence directory touched by this test.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]

    def start_redis(data_dir):
        data_dir.mkdir(parents=True, exist_ok=True)
        process = subprocess.Popen(
            [
                redis_server,
                "--bind", "127.0.0.1",
                "--protected-mode", "yes",
                "--port", str(port),
                "--dir", str(data_dir),
                "--dbfilename", "dump.rdb",
                "--appendonly", "no",
                "--save", "",
                "--loglevel", "warning",
            ],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        client = Redis(
            host="127.0.0.1", port=port, db=15, decode_responses=True,
            socket_connect_timeout=0.25, socket_timeout=2,
        )
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                client.close()
                raise RuntimeError("isolated redis-server exited during startup")
            try:
                client.ping()
            except Exception:
                time.sleep(0.05)
                continue
            try:
                server_pid = client.info("server").get("process_id")
            except Exception:
                client.close()
                stop_redis(process)
                raise RuntimeError("could not verify isolated Redis child identity") from None
            if type(server_pid) is not int or server_pid != process.pid:
                client.close()
                stop_redis(process)
                raise RuntimeError("Redis server identity does not match the spawned test child")
            return process, client
        stop_redis(process)
        client.close()
        raise RuntimeError("isolated redis-server did not become ready")

    def stop_redis(process):
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)

    process = None
    client = None
    with tempfile.TemporaryDirectory(prefix="sentinelx-rdb-restore-") as temporary_root:
        root = Path(temporary_root)
        data_dir = root / "redis-data"
        older_backup = root / "older-dump.rdb"
        try:
            process, client = start_redis(data_dir)

            # Snapshot an older state before publishing the PostgreSQL events.
            marker = f"baseline-{uuid.uuid4().hex}"
            marker_key = f"sentinelx:test:rdb-marker:{uuid.uuid4().hex}"
            client.set(marker_key, marker)
            assert client.save() is True
            shutil.copy2(data_dir / "dump.rdb", older_backup)

            ensure_consumer_group(client)
            assert publisher.publish_pending_batch(batch_size=3, redis_client=client) == 3
            initial_entries = client.xrange(stream)
            assert {fields["event_id"] for _, fields in initial_entries} == set(event_ids.values())

            deliveries = client.xreadgroup(group, "rdb-restore-worker", {stream: ">"}, count=10)
            assert deliveries and len(deliveries[0][1]) == 3
            messages = {fields["event_id"]: (message_id, fields) for message_id, fields in deliveries[0][1]}
            counters = ConsumerCounters()

            processed_id, processed_fields = messages[event_ids["processed"]]
            _process_and_ack(client, sessions, processed_id, processed_fields, counters)

            # Force the real exhausted-delivery path for one canonical event.
            terminal_id, terminal_fields = messages[event_ids["terminal"]]
            original_process_message = event_consumer.process_message

            def fail_terminal_delivery(session_factory, message_id, fields):
                if fields.get("event_id") == event_ids["terminal"]:
                    raise RuntimeError("injected terminal processing failure")
                return original_process_message(session_factory, message_id, fields)

            monkeypatch.setattr(event_consumer, "process_message", fail_terminal_delivery)
            _process_and_ack(client, sessions, terminal_id, terminal_fields, counters)
            monkeypatch.setattr(event_consumer, "process_message", original_process_message)

            # A corrupted copy is dead-lettered first. The still-pending
            # canonical delivery must remain processable afterward.
            canonical_id, canonical_fields = messages[event_ids["corrupted_copy"]]
            corrupted_event = events["corrupted_copy"].model_copy(update={"text": "corrupted copy"})
            corrupt_id = client.xadd(
                stream,
                {"event_id": corrupted_event.event_id, "payload": corrupted_event.model_dump_json()},
            )
            corrupt_delivery = client.xreadgroup(
                group, "rdb-restore-worker", {stream: ">"}, count=1,
            )[0][1][0]
            assert corrupt_delivery[0] == corrupt_id
            _process_and_ack(client, sessions, corrupt_id, corrupt_delivery[1], counters)
            _process_and_ack(client, sessions, canonical_id, canonical_fields, counters)

            with sessions() as db:
                before_receipts = {
                    row.event_id: (row.status, row.evaluation_status)
                    for row in db.scalars(
                        select(ProcessingReceipt).where(ProcessingReceipt.event_id.in_(event_ids.values()))
                    )
                }
                before_runs = {
                    event_id: db.scalar(
                        select(func.count()).select_from(EvaluationRun).where(EvaluationRun.event_id == event_id)
                    )
                    for event_id in event_ids.values()
                }
                before_run_statuses = {
                    event_id: db.scalars(
                        select(EvaluationRun.status).where(EvaluationRun.event_id == event_id)
                    ).all()
                    for event_id in event_ids.values()
                }
                dead_letters = db.scalars(
                    select(ConsumerDeadLetter).where(ConsumerDeadLetter.event_id.in_(event_ids.values()))
                ).all()
                dead_letter_classes = {(row.event_id, row.error_class) for row in dead_letters}
            assert set(before_receipts) == {event_ids["processed"], event_ids["corrupted_copy"]}
            assert all(status == "processed" and evaluation == "evaluated" for status, evaluation in before_receipts.values())
            assert before_runs == {
                event_ids["processed"]: 1,
                event_ids["terminal"]: 0,
                event_ids["corrupted_copy"]: 1,
            }
            # The transcript-only consumer path supplies no structured facts
            # and leaves evidence incomplete, so this policy's durable runs are
            # pending_evidence. This test proves run persistence and duplicate
            # suppression, not a completed successful policy outcome.
            assert before_run_statuses == {
                event_ids["processed"]: ["pending_evidence"],
                event_ids["terminal"]: [],
                event_ids["corrupted_copy"]: ["pending_evidence"],
            }
            assert (event_ids["terminal"], event_consumer.EXHAUSTED) in dead_letter_classes
            assert (event_ids["corrupted_copy"], "canonical_event_mismatch") in dead_letter_classes
            assert client.xpending(stream, group)["pending"] == 0
            assert client.xlen(dead_stream) == 2

            # Persist newer delivery, group and DLQ state, then restore the
            # earlier RDB snapshot exclusively into this test-owned process.
            assert client.save() is True
            assert client.get(marker_key) == marker
            assert client.xpending(stream, group)["pending"] == 0
            assert client.xlen(stream) == 4  # Three canonical entries plus the corrupted copy.
            assert client.xlen(dead_stream) == 2
            client.close()
            client = None
            stop_redis(process)
            process = None
            (data_dir / "dump.rdb").unlink(missing_ok=True)
            shutil.copy2(older_backup, data_dir / "dump.rdb")
            process, client = start_redis(data_dir)

            assert client.get(marker_key) == marker
            assert client.exists(stream, publisher.event_index_key(), dead_stream) == 0
            assert client.xlen(stream) == 0
            assert client.xlen(dead_stream) == 0

            # PostgreSQL's published outbox history reconstructs only valid
            # canonical events. The matching terminal event remains suppressed;
            # a corrupted-copy DLQ does not suppress its canonical event.
            cursor, first_count = publisher.reconcile_published_batch(client, after_id=0, batch_size=10)
            assert cursor is not None and first_count == 2
            rebuilt_entries = client.xrange(stream)
            rebuilt_ids = {fields["event_id"] for _, fields in rebuilt_entries}
            assert rebuilt_ids == {event_ids["processed"], event_ids["corrupted_copy"]}
            assert event_ids["terminal"] not in rebuilt_ids
            first_stream_ids = [message_id for message_id, _ in rebuilt_entries]
            assert client.hlen(publisher.event_index_key()) == 2

            cursor_again, second_count = publisher.reconcile_published_batch(client, after_id=0, batch_size=10)
            repeated_entries = client.xrange(stream)
            assert cursor_again == cursor and second_count == 2
            assert [message_id for message_id, _ in repeated_entries] == first_stream_ids
            assert {fields["event_id"] for _, fields in repeated_entries} == rebuilt_ids
            assert client.xlen(dead_stream) == 0

            with sessions() as db:
                preserved_dead_letters = db.scalars(
                    select(ConsumerDeadLetter).where(ConsumerDeadLetter.event_id.in_(event_ids.values()))
                ).all()
                assert {(row.event_id, row.error_class) for row in preserved_dead_letters} >= {
                    (event_ids["terminal"], event_consumer.EXHAUSTED),
                    (event_ids["corrupted_copy"], "canonical_event_mismatch"),
                }

            assert client.xinfo_groups(stream) == []
            ensure_consumer_group(client)
            assert client.xpending(stream, group)["pending"] == 0
            replayed = client.xreadgroup(group, "rdb-restore-recovery", {stream: ">"}, count=10)
            assert replayed and len(replayed[0][1]) == 2
            for message_id, fields in replayed[0][1]:
                _process_and_ack(client, sessions, message_id, fields, ConsumerCounters())
            assert client.xpending(stream, group)["pending"] == 0
            assert client.xlen(stream) == 2
            assert client.xlen(dead_stream) == 0

            with sessions() as db:
                final_receipts = db.scalars(
                    select(ProcessingReceipt).where(ProcessingReceipt.event_id.in_(event_ids.values()))
                ).all()
                final_runs = {
                    event_id: db.scalar(
                        select(func.count()).select_from(EvaluationRun).where(EvaluationRun.event_id == event_id)
                    )
                    for event_id in event_ids.values()
                }
                final_run_statuses = {
                    event_id: db.scalars(
                        select(EvaluationRun.status).where(EvaluationRun.event_id == event_id)
                    ).all()
                    for event_id in event_ids.values()
                }
                replay_count = db.scalar(
                    select(func.count()).select_from(ConversationEvaluationReplay).where(
                        ConversationEvaluationReplay.boundary_event_id.in_(event_ids.values())
                    )
                )
            assert {row.event_id for row in final_receipts} == {
                event_ids["processed"], event_ids["corrupted_copy"],
            }
            assert len(final_receipts) == 2
            assert all(row.attempt_count == 2 for row in final_receipts)
            assert final_runs == {
                event_ids["processed"]: 1,
                event_ids["terminal"]: 0,
                event_ids["corrupted_copy"]: 1,
            }
            assert final_run_statuses == before_run_statuses
            assert replay_count == 0
        finally:
            if client is not None:
                client.close()
            if process is not None:
                stop_redis(process)
