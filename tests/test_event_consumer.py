"""Live Redis/PostgreSQL consumer tests; never connect to the application database."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
import json
import multiprocessing
import os
import time
import signal
import uuid
from threading import Barrier, Event

import pytest
from redis import Redis
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.core import config as config_module
from src.db.base import Base
from src.db.models import (
    ConsumerDeadLetter,
    ConversationEvaluationReplay,
    EvaluationRun,
    ProcessingReceipt,
    VoiceEvent,
)
from src.policies.processing import replay_event_evaluations
from src.policies import processing as processing_module
from src.policies.registry import activate_policy_version, create_policy_draft
from src.policies.templates import policy_templates
from src.schemas.events import CanonicalVoiceEvent, make_evidence_reference
from src.schemas.policies import FactName, StructuredFact
from src.workers.event_consumer import (
    ConsumerCounters,
    _process_and_ack,
    ensure_consumer_group,
    process_message,
    recover_pending,
)
from src.workers import event_consumer

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
TEST_REDIS_URL = os.getenv("TEST_REDIS_URL")


@pytest.fixture
def consumer_system(monkeypatch):
    if not TEST_DATABASE_URL:
        pytest.skip("requires TEST_DATABASE_URL targeting sentinelx_test")
    if not TEST_REDIS_URL:
        pytest.skip("requires TEST_REDIS_URL targeting Redis DB 15")
    from sqlalchemy.engine import make_url

    redis_url = make_url(TEST_REDIS_URL)
    if redis_url.database not in ("15", 15):
        pytest.fail("consumer integration tests require TEST_REDIS_URL using Redis DB 15")
    if redis_url.host != "127.0.0.1" or redis_url.port != 56380:
        pytest.fail("consumer integration tests require the dedicated H4 Redis service at 127.0.0.1:56380")
    url = validate_test_database_url(
        TEST_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
    )
    admin = create_engine(url, connect_args={"connect_timeout": 5})
    schema = f"sentinelx_consumer_{uuid.uuid4().hex}"
    with admin.begin() as connection:
        connection.execute(text(f'CREATE SCHEMA "{schema}"'))
    engine = create_engine(
        url,
        pool_size=5,
        max_overflow=0,
        pool_timeout=5,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=15000 -c lock_timeout=5000"},
    )
    install_test_search_path(engine, schema)
    Base.metadata.create_all(engine)
    sessions = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    stream = f"sentinelx:test:consumer:{uuid.uuid4().hex}"
    dead_stream = f"{stream}:dead"
    monkeypatch.setattr(config_module.settings, "redis_stream_key", stream)
    monkeypatch.setattr(config_module.settings, "consumer_dead_letter_stream", dead_stream)
    monkeypatch.setattr(config_module.settings, "consumer_group_name", f"group-{uuid.uuid4().hex}")
    monkeypatch.setattr(config_module.settings, "consumer_claim_idle_ms", 0)
    client = Redis.from_url(TEST_REDIS_URL, decode_responses=True, socket_timeout=3)
    try:
        yield sessions, client
    finally:
        client.delete(stream, dead_stream)
        client.close()
        engine.dispose()
        with admin.begin() as connection:
            connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


def create_event(sessions, event_id="consumer-event", sequence=1, conversation="consumer-conv"):
    now = datetime.now(timezone.utc)
    canonical = CanonicalVoiceEvent(
        event_id=event_id,
        tenant_id="consumer-tenant",
        conversation_id=conversation,
        agent_id="agent-1",
        sequence_no=sequence,
        speaker="agent",
        text="I verified everything.",
        occurred_at=now,
        received_at=now,
    )
    with sessions.begin() as db:
        db.add(VoiceEvent(**canonical.model_dump()))
    return canonical


def event_fields(canonical):
    return {
        "event_id": canonical.event_id,
        "payload": canonical.model_dump_json(),
    }


def _sigkill_consumer_after_commit(schema, stream, group, event_id, checkpoint, allow_ack):
    """Run the real consumer processing path and pause at its XACK boundary."""
    from redis import Redis
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker

    from postgres_test_support import install_test_search_path, validate_test_database_url
    from src.core.config import settings as child_settings
    from src.workers.event_consumer import _process_and_ack, ConsumerCounters

    database_url = validate_test_database_url(
        os.getenv("TEST_DATABASE_URL"), child_settings.database_url, required_database="sentinelx_test"
    )
    redis_url = os.environ["TEST_REDIS_URL"]
    engine = create_engine(
        database_url,
        connect_args={"connect_timeout": 5, "options": "-c statement_timeout=15000 -c lock_timeout=5000"},
    )
    install_test_search_path(engine, schema)
    sessions = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    client = Redis.from_url(redis_url, decode_responses=True, socket_timeout=3)
    child_settings.redis_stream_key = stream
    child_settings.consumer_group_name = group
    child_settings.consumer_dead_letter_stream = f"{stream}:dead"
    consumer_name = f"sigkill-consumer-{os.getpid()}"

    class PausingAckRedis:
        def __getattr__(self, name):
            return getattr(client, name)

        def xack(self, stream_name, group_name, message_id):
            checkpoint.send({
                "kind": "post_commit_pre_xack",
                "event_id": event_id,
                "message_id": message_id,
            })
            if not allow_ack.wait(timeout=60):
                raise TimeoutError("test parent did not release the XACK checkpoint")
            return client.xack(stream_name, group_name, message_id)

    try:
        batches = client.xreadgroup(group, consumer_name, {stream: ">"}, count=1, block=5000)
        entries = batches[0][1] if batches else []
        if len(entries) != 1 or entries[0][1].get("event_id") != event_id:
            checkpoint.send({"kind": "unexpected_delivery"})
            return
        message_id, fields = entries[0]
        _process_and_ack(
            PausingAckRedis(), sessions, message_id, fields, ConsumerCounters()
        )
    except BaseException as exc:
        # Send only a class name; never serialize a database or Redis exception.
        try:
            checkpoint.send({"kind": "child_error", "error_class": type(exc).__name__})
        except (BrokenPipeError, EOFError, OSError):
            pass
        return
    finally:
        client.close()
        engine.dispose()
        checkpoint.close()


def install_active_policy(sessions):
    template = policy_templates()[0]
    with sessions.begin() as db:
        draft = create_policy_draft(
            db,
            tenant_id="consumer-tenant",
            owner_id="owner",
            draft=template.model_copy(update={"policy_id": "consumer-policy"}),
        )
        activate_policy_version(
            db,
            tenant_id="consumer-tenant",
            policy_id="consumer-policy",
            version=draft.version,
            approved_by="reviewer",
            approval_reference="task010-test-approval",
            approved_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )


def test_group_creation_commit_before_ack_and_pending_recovery(consumer_system):
    sessions, client = consumer_system
    canonical = create_event(sessions)
    install_active_policy(sessions)
    message_id = client.xadd(settings.redis_stream_key, event_fields(canonical))
    ensure_consumer_group(client)
    ensure_consumer_group(client)  # Restart/idempotent group setup.
    messages = client.xreadgroup(
        settings.consumer_group_name, "worker-1", {settings.redis_stream_key: ">"}, count=1
    )
    assert messages[0][1][0][0] == message_id

    outcome = process_message(sessions, message_id, messages[0][1][0][1])
    assert outcome.acknowledge and outcome.pending_evaluation
    # Simulate process death after commit and before XACK.
    with sessions() as db:
        receipt = db.scalar(select(ProcessingReceipt).where(ProcessingReceipt.event_id == canonical.event_id))
        assert receipt is not None and receipt.status == "processed"
        assert receipt.evaluation_status == "evaluated"
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 1
    counters = ConsumerCounters()
    next_id = recover_pending(client, "worker-2", sessions, counters)
    assert next_id == "0-0"
    assert counters.reclaimed_pending == 1
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 1
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 1
        receipt = db.scalar(select(ProcessingReceipt))
        assert receipt.attempt_count == 2
        run = db.scalar(select(EvaluationRun))
        assert (run.policy_id, run.policy_version, run.outcome, run.status) == (
            "consumer-policy", 1, "inconclusive", "pending_evidence"
        )


def test_malformed_event_is_durably_dead_lettered_without_text(consumer_system):
    sessions, client = consumer_system
    ensure_consumer_group(client)
    message_id = client.xadd(
        settings.redis_stream_key,
        {"event_id": "broken", "payload": '{"text":"sensitive text"}'},
    )
    client.xreadgroup(settings.consumer_group_name, "worker", {settings.redis_stream_key: ">"}, count=1)
    counters = ConsumerCounters()
    _process_and_ack(client, sessions, message_id, {"event_id": "broken", "payload": '{"text":"sensitive text"}'}, counters)
    with sessions() as db:
        dead = db.scalar(select(ConsumerDeadLetter))
        assert dead is not None
        assert dead.stream_message_id == message_id
        assert "sensitive text" not in dead.error_detail
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
    dead_entries = client.xrange(settings.consumer_dead_letter_stream)
    assert len(dead_entries) == 1
    assert dead_entries[0][1]["source_message_id"] == message_id
    assert "sensitive text" not in str(dead_entries[0][1])


def test_dlq_xadd_failure_preserves_database_evidence_and_pending_delivery(consumer_system, monkeypatch, caplog):
    sessions, client = consumer_system
    ensure_consumer_group(client)
    fields = {"event_id": "dlq-failure-event", "payload": '{"text":"private payload"}'}
    message_id = client.xadd(settings.redis_stream_key, fields)
    client.xreadgroup(settings.consumer_group_name, "worker-1", {settings.redis_stream_key: ">"}, count=1)
    original_xadd = client.xadd

    def fail_dlq_append(stream, values, **kwargs):
        if stream == settings.consumer_dead_letter_stream:
            raise ConnectionError("private redis failure detail")
        return original_xadd(stream, values, **kwargs)

    monkeypatch.setattr(client, "xadd", fail_dlq_append)
    counters = ConsumerCounters()
    _process_and_ack(client, sessions, message_id, fields, counters)

    # The database transaction committed the integrity evidence before Redis
    # publication. Failed DLQ append must leave the source entry pending.
    with sessions() as db:
        letters = db.scalars(select(ConsumerDeadLetter)).all()
        assert len(letters) == 1
        assert letters[0].stream_message_id == message_id
        assert letters[0].error_class == "event_validation_error"
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 0
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 0
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 1
    assert client.xlen(settings.consumer_dead_letter_stream) == 0
    assert counters.acknowledgement_failures == 0
    assert counters.processing_failures == 1
    assert "private payload" not in caplog.text
    assert "private redis failure detail" not in caplog.text

    monkeypatch.setattr(client, "xadd", original_xadd)
    recover_pending(client, "worker-2", sessions, counters)
    with sessions() as db:
        letters = db.scalars(select(ConsumerDeadLetter)).all()
        assert len(letters) == 1
        assert letters[0].stream_message_id == message_id
        assert letters[0].error_class == "event_validation_error"
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 0
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 0
    assert counters.dead_lettered == 1
    assert client.xlen(settings.consumer_dead_letter_stream) == 1
    dead_fields = client.xrange(settings.consumer_dead_letter_stream)[0][1]
    assert dead_fields["source_message_id"] == message_id
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
    assert "private payload" not in str(dead_fields)
    assert "private redis failure detail" not in caplog.text


def test_concurrent_deliveries_create_one_receipt_and_evaluation(consumer_system):
    sessions, _client = consumer_system
    canonical = create_event(sessions, event_id="concurrent-consumer-event")
    install_active_policy(sessions)
    barrier = Barrier(2)

    def process(message_id):
        barrier.wait(timeout=5)
        return process_message(sessions, message_id, event_fields(canonical))

    with ThreadPoolExecutor(max_workers=2) as executor:
        futures = [executor.submit(process, f"{index}-0") for index in (1, 2)]
        outcomes = [future.result(timeout=10) for future in futures]
    assert sum(outcome.duplicate for outcome in outcomes) == 1
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 1
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 1


def test_conflicting_event_id_payload_is_dead_lettered(consumer_system):
    sessions, _client = consumer_system
    original = create_event(sessions, event_id="conflicting-consumer-event")
    process_message(sessions, "1-0", event_fields(original))
    conflict = original.model_copy(update={"text": "different payload"})
    outcome = process_message(sessions, "2-0", event_fields(conflict))
    assert outcome.dead_letter is not None
    assert outcome.dead_letter["error_class"] == "event_id_payload_conflict"
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 1
        assert db.scalar(select(func.count()).select_from(ConsumerDeadLetter)) == 1


def test_no_policy_and_explicit_new_version_replay_preserve_history(consumer_system):
    sessions, _client = consumer_system
    canonical = create_event(sessions, event_id="replay-consumer-event")
    first = process_message(sessions, "1-0", event_fields(canonical))
    assert first.acknowledge and first.evaluation_count == 0
    with sessions() as db:
        receipt = db.scalar(select(ProcessingReceipt))
        assert receipt.status == "processed"
        assert receipt.evaluation_status == "no_active_policy"

    install_active_policy(sessions)
    with sessions.begin() as db:
        assert replay_event_evaluations(db, event_id=canonical.event_id) == 1
    template = policy_templates()[0]
    with sessions.begin() as db:
        draft = create_policy_draft(
            db,
            tenant_id="consumer-tenant",
            owner_id="owner",
            draft=template.model_copy(update={"policy_id": "consumer-policy"}),
        )
        activate_policy_version(
            db,
            tenant_id="consumer-tenant",
            policy_id="consumer-policy",
            version=draft.version,
            approved_by="reviewer",
            approval_reference="task010-review-v2",
            approved_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
    with sessions.begin() as db:
        assert replay_event_evaluations(db, event_id=canonical.event_id) == 1
    with sessions() as db:
        runs = db.scalars(select(EvaluationRun).order_by(EvaluationRun.policy_version)).all()
        assert [(run.policy_version, run.run_number) for run in runs] == [(1, 1), (2, 1)]
        receipt = db.scalar(select(ProcessingReceipt))
        assert receipt.status == "processed"
        assert receipt.evaluation_status == "evaluated"
        assert receipt.attempt_count == 1
        assert receipt.first_stream_message_id == "1-0"


def test_replay_never_replaces_historical_violation_with_inconclusive(consumer_system):
    sessions, _client = consumer_system
    canonical = create_event(sessions, event_id="violation-history-event")
    install_active_policy(sessions)
    process_message(sessions, "1-0", event_fields(canonical))
    action_fact = StructuredFact(
        name=FactName.SENSITIVE_ACTION_ATTEMPTED,
        value=True,
        evidence=make_evidence_reference(canonical.event_id, canonical.sequence_no, canonical.text),
        occurred_at=canonical.occurred_at,
    )
    with sessions.begin() as db:
        replay_event_evaluations(
            db,
            event_id=canonical.event_id,
            facts=(action_fact,),
            evidence_complete=True,
        )
    with sessions.begin() as db:
        replay_event_evaluations(db, event_id=canonical.event_id, facts=(), evidence_complete=False)
    with sessions() as db:
        runs = db.scalars(select(EvaluationRun).order_by(EvaluationRun.run_number)).all()
        assert [run.outcome for run in runs] == ["inconclusive", "violation", "inconclusive"]
        assert runs[1].reason_code == "required_prior_fact_missing"
        receipt = db.scalar(select(ProcessingReceipt))
        assert receipt.status == "processed"
        assert receipt.evaluation_status == "evaluated"


def test_database_transaction_failure_never_xacks(consumer_system, monkeypatch):
    sessions, client = consumer_system
    canonical = create_event(sessions, event_id="rollback-consumer-event")
    install_active_policy(sessions)
    ensure_consumer_group(client)
    message_id = client.xadd(settings.redis_stream_key, event_fields(canonical))
    client.xreadgroup(settings.consumer_group_name, "worker", {settings.redis_stream_key: ">"}, count=1)
    monkeypatch.setattr(
        "src.workers.event_consumer.evaluate_receipt",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(RuntimeError("forced processing failure")),
    )
    counters = ConsumerCounters()
    _process_and_ack(client, sessions, message_id, event_fields(canonical), counters)
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 1
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 0


def test_xack_failure_is_safe_after_commit_and_recovery(consumer_system, monkeypatch):
    sessions, client = consumer_system
    canonical = create_event(sessions, event_id="ack-failure-event")
    ensure_consumer_group(client)
    message_id = client.xadd(settings.redis_stream_key, event_fields(canonical))
    client.xreadgroup(settings.consumer_group_name, "worker-1", {settings.redis_stream_key: ">"}, count=1)
    original_xack = client.xack
    monkeypatch.setattr(client, "xack", lambda *_args: (_ for _ in ()).throw(ConnectionError("Redis down")))
    counters = ConsumerCounters()
    _process_and_ack(client, sessions, message_id, event_fields(canonical), counters)
    assert counters.acknowledgement_failures == 1
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 1
    monkeypatch.setattr(client, "xack", original_xack)
    recover_pending(client, "worker-2", sessions, counters)
    with sessions() as db:
        receipt = db.scalar(select(ProcessingReceipt))
        assert receipt.attempt_count == 2
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 1
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0


def test_sigkill_after_postgres_commit_before_xack_recovers_pending_delivery(consumer_system):
    sessions, client = consumer_system
    event_id = f"sigkill-consumer-{uuid.uuid4().hex}"
    canonical = create_event(sessions, event_id=event_id, conversation=f"conversation-{event_id}")
    install_active_policy(sessions)
    ensure_consumer_group(client)
    message_id = client.xadd(settings.redis_stream_key, event_fields(canonical))
    with sessions.begin() as db:
        isolated_schema = db.scalar(text("SELECT current_schema()"))

    context = multiprocessing.get_context("spawn")
    parent_checkpoint, child_checkpoint = context.Pipe(duplex=False)
    allow_ack = context.Event()
    child = context.Process(
        target=_sigkill_consumer_after_commit,
        args=(
            isolated_schema,
            settings.redis_stream_key,
            settings.consumer_group_name,
            event_id,
            child_checkpoint,
            allow_ack,
        ),
    )
    child_started = False
    try:
        child.start()
        child_started = True
        child_checkpoint.close()
        assert parent_checkpoint.poll(30), "consumer child did not reach the post-commit XACK checkpoint"
        checkpoint = parent_checkpoint.recv()
        assert checkpoint == {
            "kind": "post_commit_pre_xack", "event_id": event_id, "message_id": message_id,
        }
        assert child.is_alive(), "consumer child exited instead of pausing before XACK"
        assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 1
        with sessions() as db:
            receipt = db.scalar(select(ProcessingReceipt).where(ProcessingReceipt.event_id == event_id))
            assert receipt is not None and receipt.status == "processed"
            assert receipt.evaluation_status == "evaluated"
            assert db.scalar(select(func.count()).select_from(EvaluationRun).where(
                EvaluationRun.event_id == event_id
            )) == 1
            assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay)) == 0

        os.kill(child.pid, signal.SIGKILL)
        child.join(timeout=10)
        assert child.exitcode == -signal.SIGKILL, "consumer child was not terminated by SIGKILL"
        assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 1

        counters = ConsumerCounters()
        recover_pending(client, "sigkill-recovery-consumer", sessions, counters)
        assert counters.reclaimed_pending == 1
        assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
        with sessions() as db:
            assert db.scalar(select(func.count()).select_from(ProcessingReceipt).where(
                ProcessingReceipt.event_id == event_id
            )) == 1
            assert db.scalar(select(func.count()).select_from(EvaluationRun).where(
                EvaluationRun.event_id == event_id
            )) == 1
            receipt = db.scalar(select(ProcessingReceipt).where(ProcessingReceipt.event_id == event_id))
            assert receipt is not None and receipt.attempt_count == 2
            assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay)) == 0
    finally:
        if child_started:
            if child.is_alive():
                os.kill(child.pid, signal.SIGKILL)
            child.join(timeout=10)
            if child.is_alive():
                raise RuntimeError("SIGKILLed consumer child could not be reaped")
        parent_checkpoint.close()
        child_checkpoint.close()


def test_exhausted_delivery_attempts_are_durably_dead_lettered(consumer_system, monkeypatch):
    sessions, client = consumer_system
    ensure_consumer_group(client)
    message_id = client.xadd(
        settings.redis_stream_key,
        {"event_id": "retry-event", "payload": "{}"},
    )
    client.xreadgroup(settings.consumer_group_name, "worker", {settings.redis_stream_key: ">"}, count=1)
    monkeypatch.setattr(settings, "consumer_max_attempts", 1)
    monkeypatch.setattr(
        "src.workers.event_consumer.process_message",
        lambda *_args: (_ for _ in ()).throw(RuntimeError("temporary processing error")),
    )
    counters = ConsumerCounters()
    _process_and_ack(client, sessions, message_id, {"event_id": "retry-event", "payload": "{}"}, counters)
    with sessions() as db:
        dead = db.scalar(select(ConsumerDeadLetter))
        assert dead.error_class == "processing_attempts_exhausted"
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
    assert len(client.xrange(settings.consumer_dead_letter_stream)) == 1


def test_one_policy_evaluation_failure_does_not_block_other_policy(consumer_system, monkeypatch):
    sessions, _client = consumer_system
    canonical = create_event(sessions, event_id="policy-isolation-event")
    install_active_policy(sessions)
    template = policy_templates()[1]
    with sessions.begin() as db:
        draft = create_policy_draft(
            db,
            tenant_id="consumer-tenant",
            owner_id="owner",
            draft=template.model_copy(update={"policy_id": "consumer-recording-policy"}),
        )
        activate_policy_version(
            db,
            tenant_id="consumer-tenant",
            policy_id="consumer-recording-policy",
            version=draft.version,
            approved_by="reviewer",
            approval_reference="task010-recording-approval",
            approved_at=datetime(2026, 1, 1, tzinfo=timezone.utc),
        )
    actual_evaluate = processing_module.evaluate_policy

    def evaluate(policy, request):
        if policy.policy_id == "consumer-policy":
            raise RuntimeError("injected evaluator error")
        return actual_evaluate(policy, request)

    monkeypatch.setattr(processing_module, "evaluate_policy", evaluate)
    outcome = process_message(sessions, "policy-error-1", event_fields(canonical))
    assert outcome.acknowledge and outcome.evaluation_count == 2
    with sessions() as db:
        receipt = db.scalar(select(ProcessingReceipt))
        assert receipt.status == "processed_with_errors"
        runs = db.scalars(select(EvaluationRun).order_by(EvaluationRun.policy_id)).all()
        assert [(run.policy_id, run.status) for run in runs] == [
            ("consumer-policy", "failed"),
            ("consumer-recording-policy", "pending_evidence"),
        ]


def test_real_redis_xautoclaim_cleans_trimmed_pending_entry(consumer_system):
    sessions, client = consumer_system
    ensure_consumer_group(client)
    message_id = client.xadd(settings.redis_stream_key, {"event_id": "will-be-trimmed", "payload": "{}"})
    client.xreadgroup(settings.consumer_group_name, "worker-1", {settings.redis_stream_key: ">"}, count=1)
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 1
    client.xdel(settings.redis_stream_key, message_id)

    observed = []

    class CapturingRedis:
        def __getattr__(self, name):
            return getattr(client, name)

        def xautoclaim(self, *args, **kwargs):
            response = client.xautoclaim(*args, **kwargs)
            observed.append(response)
            return response

    counters = ConsumerCounters()
    recover_pending(CapturingRedis(), "worker-2", sessions, counters)
    assert len(observed[0]) >= 3
    deleted_ids = observed[0][2]
    message_pairs = observed[0][1]
    assert message_id in deleted_ids or any(mid == message_id and fields is None for mid, fields in message_pairs)
    assert counters.trimmed_pending_entries == 1
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 0

    recover_pending(CapturingRedis(), "worker-2", sessions, counters)
    assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 0


@pytest.mark.parametrize("shutdown_signal", [signal.SIGTERM, signal.SIGINT])
def test_signal_shutdown_leaves_unprocessed_messages_recoverable(
    consumer_system, monkeypatch, shutdown_signal
):
    sessions, client = consumer_system
    message_ids = [
        client.xadd(settings.redis_stream_key, {"event_id": f"pending-{index}", "payload": "{}"})
        for index in range(2)
    ]
    handlers = {}

    def fake_signal(sig, handler):
        prior = handlers.get(sig, "previous")
        handlers[sig] = handler
        return prior

    monkeypatch.setattr(event_consumer.signal, "signal", fake_signal)
    read_new = event_consumer.read_new_messages

    def read_and_signal(redis_client, consumer_name):
        batches = read_new(redis_client, consumer_name)
        handlers[shutdown_signal](shutdown_signal, None)
        return batches

    monkeypatch.setattr(event_consumer, "read_new_messages", read_and_signal)
    monkeypatch.setattr(event_consumer, "engine", type("Engine", (), {"dispose": lambda self: None})())
    # This test verifies signal handling and Redis PEL recoverability using its
    # injected session factory. Startup preflight is covered separately by the
    # worker preflight tests and must not connect to the module's Compose DB URL.
    monkeypatch.setattr(event_consumer, "preflight_runtime_database", lambda: None)
    event_consumer.main(
        stop_event=Event(),
        redis_client=client,
        session_factory=sessions,
        install_signals=True,
    )

    pending = client.xpending(settings.redis_stream_key, settings.consumer_group_name)
    assert pending["pending"] == 2
    recovered = client.xautoclaim(
        settings.redis_stream_key,
        settings.consumer_group_name,
        "recovery-worker",
        0,
        start_id="0-0",
        count=10,
    )
    assert {message_id for message_id, _fields in recovered[1]} == set(message_ids)
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 0


@pytest.mark.parametrize("concurrent", [False, True])
def test_corrupt_first_delivery_cannot_block_corrected_event(consumer_system, concurrent):
    sessions, client = consumer_system
    event = create_event(sessions)
    install_active_policy(sessions)
    ensure_consumer_group(client)
    stream = settings.redis_stream_key
    group = settings.consumer_group_name
    counters = ConsumerCounters()

    def deliver(payload):
        message_id = client.xadd(stream, event_fields(payload))
        messages = client.xreadgroup(group, "worker", {stream: ">"}, count=1)
        assert messages[0][1][0][0] == message_id
        _process_and_ack(client, sessions, message_id, messages[0][1][0][1], counters)
        assert client.xpending(stream, group)["pending"] == 0
        return message_id

    bad_id = deliver(event.model_copy(update={"text": "corrupted"}))
    assert client.xlen(settings.consumer_dead_letter_stream) == 1
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(ProcessingReceipt)) == 0
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 0
        dead = db.scalars(select(ConsumerDeadLetter)).one()
        assert dead.error_class == "canonical_event_mismatch"
        assert dead.stream_message_id == bad_id
        audit_id = dead.id

    if concurrent:
        barrier = Barrier(2)

        def process(message_id):
            barrier.wait(timeout=5)
            return process_message(sessions, message_id, event_fields(event))

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(process, mid) for mid in ("2-0", "3-0")]
            results = [future.result(timeout=10) for future in futures]
        assert all(result.acknowledge and not result.dead_letter for result in results)
        assert sum(result.duplicate for result in results) == 1
    else:
        deliver(event)
    deliver(event)
    assert counters.duplicate_deliveries == 1
    assert client.xlen(settings.consumer_dead_letter_stream) == 1
    with sessions() as db:
        receipt = db.scalars(select(ProcessingReceipt)).one()
        assert receipt.event_id == event.event_id
        assert (receipt.status, receipt.evaluation_status) == ("processed", "evaluated")
        assert db.scalars(select(EvaluationRun)).one().event_id == event.event_id
        dead = db.scalars(select(ConsumerDeadLetter)).one()
        assert (dead.id, dead.stream_message_id, dead.error_class) == (
            audit_id, bad_id, "canonical_event_mismatch",
        )


def _legacy_mismatch(sessions, event):
    corrupted = event.model_copy(update={"tenant_id": "wrong-tenant"})
    fields = event_fields(corrupted)
    fields["payload"] = json.dumps(corrupted.model_dump(mode="json"), sort_keys=True)
    result = process_message(sessions, "1-0", fields)
    assert result.dead_letter["error_class"] == "canonical_event_mismatch"
    digest = hashlib.sha256(corrupted.model_dump_json().encode()).hexdigest()
    assert digest != result.dead_letter["payload_sha256"]
    with sessions.begin() as db:
        db.add(ProcessingReceipt(
            event_id=event.event_id, tenant_id=corrupted.tenant_id,
            conversation_id=event.conversation_id, sequence_no=event.sequence_no,
            first_stream_message_id="1-0", payload_sha256=digest,
            status="dead_lettered", evaluation_status="not_started",
            error_class="canonical_event_mismatch", error_detail=result.dead_letter["error_detail"],
        ))
    return digest, result.dead_letter["payload_sha256"]


def test_legacy_mismatch_receipt_recovers_without_losing_dead_letter(consumer_system, monkeypatch):
    from src.workers import outbox_publisher

    sessions, client = consumer_system
    event = create_event(sessions)
    install_active_policy(sessions)
    original_digest, raw_digest = _legacy_mismatch(sessions, event)
    monkeypatch.setattr(outbox_publisher, "SessionLocal", sessions)
    payload = event.model_dump(mode="json")
    stream = settings.redis_stream_key
    try:
        original = outbox_publisher.ensure_event_published(client, event.event_id, payload)
        client.xgroup_create(stream, settings.consumer_group_name, id="$")
        outbox_publisher._repair_skipped_entry(client, event.event_id, payload, original)
        assert client.xlen(stream) == 2
        message_id, fields = client.xrevrange(stream, count=1)[0]
        assert process_message(sessions, message_id, fields).evaluation_count == 1
        assert process_message(sessions, "4-0", fields).duplicate
        with sessions() as db:
            receipt = db.scalars(select(ProcessingReceipt)).one()
            assert receipt.status == "processed" and receipt.tenant_id == event.tenant_id
            assert db.scalars(select(EvaluationRun)).one().event_id == event.event_id
            dead = db.scalars(select(ConsumerDeadLetter)).one()
            assert dead.tenant_id == "wrong-tenant"
            assert dead.payload_sha256 == raw_digest
            assert dead.event_metadata["receipt_recovery"]["original_canonical_sha256"] == original_digest
            assert dead.event_metadata["receipt_recovery"]["corrected_stream_message_id"] == message_id
    finally:
        client.delete(outbox_publisher.event_index_key())


@pytest.mark.parametrize("scenario", ["completed", "failed", "pending_evidence", "retired", "missing", "conflict"])
def test_legacy_recovery_requires_consistent_evidence_and_zero_history(consumer_system, scenario):
    from src.policies.registry import retire_policy_version
    from src.workers.outbox_publisher import _receipt_disposition

    sessions, _client = consumer_system
    event = create_event(sessions)
    install_active_policy(sessions)
    original, _raw = _legacy_mismatch(sessions, event)
    with sessions.begin() as db:
        if scenario == "missing":
            db.scalar(select(ProcessingReceipt)).first_stream_message_id = "missing-0"
        elif scenario == "conflict":
            db.scalar(select(ProcessingReceipt)).sequence_no += 1
        else:
            db.add(EvaluationRun(
                event_id=event.event_id, tenant_id=event.tenant_id, conversation_id=event.conversation_id,
                policy_id="consumer-policy", policy_version=1, run_number=1,
                status="completed" if scenario == "retired" else scenario,
            ))
            if scenario == "retired":
                retire_policy_version(db, tenant_id=event.tenant_id, policy_id="consumer-policy", version=1)

    with sessions() as db:
        assert db.execute(select(_receipt_disposition())).scalar_one() == "review"
    outcome = process_message(sessions, "2-0", event_fields(event))
    assert not outcome.acknowledge and outcome.evaluation_count == 0
    with sessions() as db:
        receipt = db.scalars(select(ProcessingReceipt)).one()
        assert receipt.status == "dead_lettered" and receipt.payload_sha256 == original
        assert "receipt_recovery" not in db.scalars(select(ConsumerDeadLetter)).one().event_metadata
        expected = 0 if scenario in {"missing", "conflict"} else 1
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == expected


def test_concurrent_historical_recovery_waits_for_receipt_lock(consumer_system, monkeypatch):
    sessions, _client = consumer_system
    event = create_event(sessions)
    install_active_policy(sessions)
    original, raw = _legacy_mismatch(sessions, event)
    entered, release = Event(), Event()
    writers = []
    evaluate = event_consumer.evaluate_receipt

    def hold_writer(db, **kwargs):
        writers.append(db.scalar(select(func.pg_backend_pid())))
        entered.set()
        assert release.wait(timeout=10)
        return evaluate(db, **kwargs)

    monkeypatch.setattr(event_consumer, "evaluate_receipt", hold_writer)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first = pool.submit(process_message, sessions, "2-0", event_fields(event))
        try:
            assert entered.wait(timeout=5)
            second = pool.submit(process_message, sessions, "3-0", event_fields(event))
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                with sessions() as observer:
                    if observer.scalar(text(
                        "SELECT EXISTS (SELECT FROM pg_stat_activity "
                        "WHERE :writer = ANY(pg_blocking_pids(pid)))"
                    ), {"writer": writers[0]}):
                        break
                time.sleep(0.01)
            else:
                pytest.fail("second recovery did not wait for the first transaction")
        finally:
            release.set()
        assert first.result(timeout=10).evaluation_count == 1
        duplicate = second.result(timeout=10)
        assert duplicate.acknowledge and duplicate.duplicate
    assert len(writers) == 1
    with sessions() as db:
        assert db.scalars(select(EvaluationRun)).one().run_number == 1
        receipt = db.scalars(select(ProcessingReceipt)).one()
        assert receipt.status == "processed" and receipt.attempt_count == 3
        dead = db.scalars(select(ConsumerDeadLetter)).one()
        assert dead.payload_sha256 == raw
        assert dead.event_metadata["receipt_recovery"]["original_canonical_sha256"] == original
        assert dead.event_metadata["receipt_recovery"]["corrected_stream_message_id"] == "2-0"


def test_failed_historical_recovery_rolls_back_evidence_and_receipt(consumer_system, monkeypatch):
    sessions, _client = consumer_system
    event = create_event(sessions)
    install_active_policy(sessions)
    digest, _raw = _legacy_mismatch(sessions, event)
    evaluate = event_consumer.evaluate_receipt

    def fail_after_flush(db, **kwargs):
        evaluate(db, **kwargs)
        db.flush()
        raise RuntimeError("injected recovery failure")

    monkeypatch.setattr(event_consumer, "evaluate_receipt", fail_after_flush)
    with pytest.raises(RuntimeError, match="injected recovery failure"):
        process_message(sessions, "2-0", event_fields(event))
    with sessions() as db:
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 0
        receipt = db.scalars(select(ProcessingReceipt)).one()
        assert receipt.status == "dead_lettered" and receipt.payload_sha256 == digest
        assert "receipt_recovery" not in db.scalars(select(ConsumerDeadLetter)).one().event_metadata


def test_runtime_evaluation_and_replay_without_history_update():
    from sqlalchemy.engine import make_url
    from test_finding_persistence_postgres import isolated_database

    runtime_url = os.getenv("TEST_RUNTIME_DATABASE_URL")
    if not (TEST_DATABASE_URL and os.getenv("MIGRATION_DATABASE_URL") and runtime_url):
        pytest.skip("requires TEST_DATABASE_URL, MIGRATION_DATABASE_URL and TEST_RUNTIME_DATABASE_URL on sentinelx_test")
    url = validate_test_database_url(runtime_url, settings.database_url, required_database="sentinelx_test")
    if make_url(url).username != "sentinelx_runtime":
        pytest.fail("TEST_RUNTIME_DATABASE_URL must use sentinelx_runtime")

    with isolated_database() as (admin_sessions, admin_engine, schema, _setup):
        event = create_event(admin_sessions)
        install_active_policy(admin_sessions)
        _legacy_mismatch(admin_sessions, event)
        # Mirror only the necessary existing worker permissions on disposable
        # objects. Never grant anything on public or on application objects.
        with admin_engine.begin() as conn:
            assert conn.scalar(text("SELECT current_schema()")) == schema
            conn.execute(text(f'GRANT USAGE ON SCHEMA "{schema}" TO sentinelx_runtime'))
            for table, privileges in (
                ("voice_events", "SELECT"),
                ("policy_versions", "SELECT"),
                ("processing_receipts", "SELECT, INSERT, UPDATE"),
                ("consumer_dead_letters", "SELECT, INSERT, UPDATE"),
                ("evaluation_runs", "SELECT, INSERT"),
                ("finding_generation_jobs", "SELECT, INSERT, UPDATE"),
            ):
                conn.execute(text(f'GRANT {privileges} ON "{schema}".{table} TO sentinelx_runtime'))
            for seq in ("processing_receipts", "consumer_dead_letters", "evaluation_runs", "finding_generation_jobs"):
                conn.execute(text(f'GRANT USAGE ON SEQUENCE "{schema}".{seq}_id_seq TO sentinelx_runtime'))

        engine = create_engine(url, connect_args={"connect_timeout": 5, "options": "-c statement_timeout=10000"})
        try:
            install_test_search_path(engine, schema)
            runtime = sessionmaker(bind=engine, autoflush=False)
            with runtime() as db:
                assert db.execute(text("SELECT session_user, current_user, current_schema()")).one() == (
                    "sentinelx_runtime", "sentinelx_runtime", schema,
                )
                assert not db.scalar(text("SELECT has_any_column_privilege('evaluation_runs', 'UPDATE')"))
            assert process_message(runtime, "2-0", event_fields(event)).evaluation_count == 1
            assert process_message(runtime, "3-0", event_fields(event)).duplicate
            with runtime.begin() as db:
                assert replay_event_evaluations(db, event_id=event.event_id) == 1
            with runtime() as db:
                runs = db.scalars(select(EvaluationRun).order_by(EvaluationRun.run_number)).all()
                assert [run.run_number for run in runs] == [1, 2]
                assert all(run.status == "pending_evidence" for run in runs)
        finally:
            engine.dispose()


def test_reconstructed_stream_id_keeps_distinct_dead_letters(consumer_system):
    sessions, _ = consumer_system
    keys = []
    for payload in ("bad-one", "bad-two", "bad-two"):
        result = process_message(sessions, "1-0", {"event_id": "evt", "payload": payload})
        keys.append(result.dead_letter["delivery_key"])
    assert keys[0] != keys[1] == keys[2]
    with sessions() as db:
        rows = db.scalars(select(ConsumerDeadLetter).order_by(ConsumerDeadLetter.id)).all()
        assert [row.attempt_count for row in rows] == [1, 2]
        assert [row.stream_message_id for row in rows] == ["1-0", keys[1]]
        assert all(row.event_metadata["source_message_id"] == "1-0" for row in rows)


@pytest.mark.parametrize("corrupt", [False, True])
def test_terminal_disposition_after_stream_loss(consumer_system, monkeypatch, corrupt):
    from src.workers import outbox_publisher as publisher

    sessions, client = consumer_system
    monkeypatch.setattr(publisher, "SessionLocal", sessions)
    event = create_event(sessions)
    payload = event.model_dump(mode="json")
    with sessions.begin() as db:
        db.add(publisher.OutboxRecord(
            event_id=event.event_id, payload=payload, status="published", published_at=func.now(),
        ))
    stream = settings.redis_stream_key
    copy = event.model_copy(update={"text": "corrupted"}) if corrupt else event
    original = client.xadd(stream, event_fields(copy))
    event_consumer.dead_letter_failed_message(
        sessions, original, event_fields(copy), error_class=event_consumer.EXHAUSTED,
        error_detail="attempts exhausted", attempt_count=5,
    )
    client.delete(stream)
    try:
        for _ in range(2):
            assert publisher.reconcile_published_batch(client)[1] == int(corrupt)
            assert client.xlen(stream) == int(corrupt)
        outcome = process_message(sessions, "2-0", event_fields(event))
        assert outcome.acknowledge and outcome.duplicate == (not corrupt)
        with sessions() as db:
            assert len(db.scalars(select(ProcessingReceipt)).all()) == int(corrupt)
    finally:
        client.delete(publisher.event_index_key())


def test_binary_stream_entry_does_not_block_neighbors(consumer_system, monkeypatch):
    sessions, client = consumer_system
    monkeypatch.setattr(settings, "redis_url", TEST_REDIS_URL)
    raw = event_consumer.create_redis_client()
    try:
        ensure_consumer_group(raw)
        for fields in (
            event_fields(create_event(sessions, "before")),
            {b"payload": b"\xff"},
            event_fields(create_event(sessions, "after", 2)),
        ):
            client.xadd(settings.redis_stream_key, fields)
        entries = raw.xreadgroup(settings.consumer_group_name, "worker", {settings.redis_stream_key: ">"})[0][1]
        assert len(entries) == 3 and entries[1][1][b"payload"] == b"\xff"
        for message_id, fields in entries:
            _process_and_ack(raw, sessions, message_id.decode("ascii"), fields, ConsumerCounters())
        assert client.xpending(settings.redis_stream_key, settings.consumer_group_name)["pending"] == 0
        with sessions() as db:
            assert set(db.scalars(select(ProcessingReceipt.event_id))) == {"before", "after"}
            assert db.scalars(select(ConsumerDeadLetter)).one().error_class == "invalid_stream_fields"
    finally:
        raw.close()
