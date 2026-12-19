"""Live Redis/PostgreSQL consumer tests; never connect to the application database."""

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import os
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
