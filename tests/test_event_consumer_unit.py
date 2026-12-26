from threading import Event
import signal
import time
from types import SimpleNamespace

from src.workers import event_consumer


class FakeRedis:
    def __init__(self):
        self.closed = False
        self.acked = []

    def xgroup_create(self, *args, **kwargs):
        return True

    def xautoclaim(self, *args, **kwargs):
        return "0-0", [], []

    def xpending_range(self, *args, **kwargs):
        return [{"times_delivered": 1}]

    def xack(self, *args):
        self.acked.append(args[-1])
        return 1

    def close(self):
        self.closed = True


def test_retry_backoff_is_exponential_and_capped(monkeypatch):
    monkeypatch.setattr(event_consumer.settings, "consumer_backoff_base_seconds", 2)
    monkeypatch.setattr(event_consumer.settings, "consumer_backoff_max_seconds", 5)
    assert event_consumer.retry_delay(1) == 2
    assert event_consumer.retry_delay(2) == 4
    assert event_consumer.retry_delay(4) == 5


def test_database_failure_leaves_message_pending_without_ack(monkeypatch):
    client = FakeRedis()
    counters = event_consumer.ConsumerCounters()
    monkeypatch.setattr(
        event_consumer,
        "process_message",
        lambda *_args: (_ for _ in ()).throw(RuntimeError("database unavailable")),
    )
    monkeypatch.setattr(event_consumer.settings, "consumer_max_attempts", 5)
    event_consumer._process_and_ack(client, None, "1-0", {"payload": "{}"}, counters)
    assert client.acked == []
    assert counters.processing_failures == 1
    assert counters.retry_attempts == 1


def test_negative_processing_decision_leaves_message_pending(monkeypatch):
    client = FakeRedis()
    monkeypatch.setattr(event_consumer, "process_message", lambda *_: event_consumer.ProcessOutcome(False))
    counters = event_consumer.ConsumerCounters()
    event_consumer._process_and_ack(client, None, "1-0", {"payload": "{}"}, counters)
    assert client.acked == []
    assert counters.retry_attempts == 1


def test_dead_letter_stream_is_not_trimmed(monkeypatch):
    class DeadLetterRedis(FakeRedis):
        def __init__(self):
            super().__init__()
            self.append_options = None

        def xadd(self, stream, fields, **kwargs):
            self.append_options = (stream, fields, kwargs)
            return "2-0"

    client = DeadLetterRedis()
    outcome = event_consumer.ProcessOutcome(acknowledge=True, dead_letter={"event_id": "bad-event"})
    monkeypatch.setattr(event_consumer, "process_message", lambda *_args: outcome)
    event_consumer._process_and_ack(
        client, None, "1-0", {"event_id": "bad-event"}, event_consumer.ConsumerCounters()
    )
    assert client.append_options == (
        event_consumer.settings.consumer_dead_letter_stream,
        {"event_id": "bad-event"},
        {},
    )
    assert client.acked == ["1-0"]


def test_shutdown_stops_polling_and_closes_managed_redis(monkeypatch):
    stop = Event()
    client = FakeRedis()
    disposed = []
    monkeypatch.setattr(event_consumer, "create_redis_client", lambda: client)
    monkeypatch.setattr(event_consumer, "preflight_runtime_database", lambda: None)
    monkeypatch.setattr(event_consumer, "engine", SimpleNamespace(dispose=lambda: disposed.append(True)))
    monkeypatch.setattr(event_consumer, "recover_pending", lambda *_args, **_kwargs: "0-0")

    def read_once(*_args):
        stop.set()
        return []

    monkeypatch.setattr(event_consumer, "read_new_messages", read_once)
    event_consumer.main(stop_event=stop, install_signals=False)
    assert client.closed
    assert disposed == [True]


def test_redis_poll_outage_retries_with_backoff(monkeypatch):
    stop = Event()
    client = FakeRedis()
    disposed = []
    attempts = []
    monkeypatch.setattr(event_consumer, "create_redis_client", lambda: client)
    monkeypatch.setattr(event_consumer, "preflight_runtime_database", lambda: None)
    monkeypatch.setattr(event_consumer, "engine", SimpleNamespace(dispose=lambda: disposed.append(True)))
    monkeypatch.setattr(event_consumer, "recover_pending", lambda *_args, **_kwargs: "0-0")
    monkeypatch.setattr(event_consumer, "retry_delay", lambda _attempt: 0)

    def read_once(*_args):
        attempts.append(1)
        if len(attempts) == 1:
            raise ConnectionError("Redis unavailable")
        stop.set()
        return []

    monkeypatch.setattr(event_consumer, "read_new_messages", read_once)
    event_consumer.main(stop_event=stop, install_signals=False)
    assert len(attempts) == 2
    assert client.closed
    assert disposed == [True]


def test_trimmed_claim_entries_and_deleted_ids_are_cleaned_idempotently():
    class ClaimRedis(FakeRedis):
        def __init__(self):
            super().__init__()
            self.responses = [
                ("0-0", [("10-0", None)], ["11-0"]),
                ("0-0", [], []),
            ]
            self.claims = 0

        def xautoclaim(self, *args, **kwargs):
            self.claims += 1
            return self.responses.pop(0)

    client = ClaimRedis()
    counters = event_consumer.ConsumerCounters()
    assert event_consumer.process_message(None, "10-0", None).acknowledge is False
    assert event_consumer.dead_letter_failed_message(
        None, "10-0", None, error_class="trimmed", error_detail="missing", attempt_count=1
    ).acknowledge is False
    assert event_consumer.recover_pending(client, "worker", None, counters) == "0-0"
    assert client.acked == ["11-0", "10-0"]
    assert counters.trimmed_pending_entries == 2
    assert event_consumer.recover_pending(client, "worker", None, counters) == "0-0"
    assert client.acked == ["11-0", "10-0"]
    assert client.claims == 2


def test_recovery_stops_between_reclaimed_messages(monkeypatch):
    class MultiMessageRedis(FakeRedis):
        def xautoclaim(self, *args, **kwargs):
            return "12-0", [("10-0", {"payload": "one"}), ("11-0", {"payload": "two"})], []

    client = MultiMessageRedis()
    stop = Event()
    processed = []
    counters = event_consumer.ConsumerCounters()

    def process_one(_client, _sessions, message_id, _fields, _counters):
        processed.append(message_id)
        stop.set()

    monkeypatch.setattr(event_consumer, "_process_and_ack", process_one)
    cursor = event_consumer.recover_pending(client, "worker", None, counters, stop_event=stop)
    assert cursor == "12-0"
    assert processed == ["10-0"]
    assert client.acked == []


def test_shutdown_signal_handler_sets_bounded_deadline(monkeypatch):
    handlers = {}

    def fake_signal(sig, handler):
        prior = handlers.get(sig, "previous")
        handlers[sig] = handler
        return prior

    monkeypatch.setattr(event_consumer.signal, "signal", fake_signal)
    stop = Event()
    previous, deadline = event_consumer._install_signal_handlers(stop)
    assert set(previous) == {signal.SIGTERM, signal.SIGINT}
    handlers[signal.SIGTERM](signal.SIGTERM, None)
    first_deadline = deadline[0]
    assert stop.is_set() and first_deadline is not None
    handlers[signal.SIGINT](signal.SIGINT, None)
    assert deadline[0] == first_deadline


def test_shutdown_overrun_logs_after_current_operation_finishes(monkeypatch, caplog):
    stop = Event()
    client = FakeRedis()
    handlers = {}
    disposed = []

    def fake_signal(sig, handler):
        previous = handlers.get(sig, "previous")
        handlers[sig] = handler
        return previous

    monkeypatch.setattr(event_consumer.signal, "signal", fake_signal)
    monkeypatch.setattr(event_consumer, "create_redis_client", lambda: client)
    monkeypatch.setattr(event_consumer, "preflight_runtime_database", lambda: None)
    monkeypatch.setattr(event_consumer, "engine", SimpleNamespace(dispose=lambda: disposed.append(True)))
    monkeypatch.setattr(event_consumer, "recover_pending", lambda *_args, **_kwargs: "0-0")
    monkeypatch.setattr(event_consumer.settings, "consumer_shutdown_timeout_seconds", 0.001)
    monkeypatch.setattr(
        event_consumer,
        "read_new_messages",
        lambda *_args: [("stream", [("1-0", {"payload": "{}"})])],
    )
    completed = []

    def finish_current(_client, _sessions, _message, _fields, _counters):
        handlers[signal.SIGTERM](signal.SIGTERM, None)
        time.sleep(0.01)
        completed.append(True)  # Current operation returns; main does not cancel it.

    monkeypatch.setattr(event_consumer, "_process_and_ack", finish_current)
    event_consumer.main(stop_event=stop, install_signals=True)
    assert completed == [True]
    assert client.closed
    assert disposed == [True]
    assert "Consumer shutdown deadline exceeded" in caplog.text


def test_corrupt_delivery_never_reserves_receipt_before_canonical_retry(monkeypatch):
    from datetime import datetime, timezone
    import hashlib
    from unittest.mock import MagicMock, Mock

    from src.db.models import ProcessingReceipt, VoiceEvent
    from src.schemas.events import CanonicalVoiceEvent

    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    event = CanonicalVoiceEvent(
        event_id="evt", tenant_id="tenant", conversation_id="conversation",
        agent_id="agent", sequence_no=1, speaker="agent", text="canonical",
        occurred_at=now, received_at=now,
    )
    source = VoiceEvent(**event.model_dump())
    sessions = MagicMock()
    db = sessions.begin.return_value.__enter__.return_value
    evaluate = Mock(return_value=("processed", 1, 0, 1, 0))
    monkeypatch.setattr(event_consumer, "evaluate_receipt", evaluate)
    db.scalar.side_effect = [source, None]
    bad = event.model_copy(update={"text": "corrupt"})
    result = event_consumer.process_message(
        sessions, "1-0", {"event_id": event.event_id, "payload": bad.model_dump_json()},
    )
    assert result.acknowledge and result.dead_letter["error_class"] == "canonical_event_mismatch"
    assert all(call.args[0].is_select for call in db.scalar.call_args_list)
    assert db.execute.call_args.args[0].table.name == "consumer_dead_letters"
    evaluate.assert_not_called()

    receipt = ProcessingReceipt(
        event_id=event.event_id, tenant_id=event.tenant_id, conversation_id=event.conversation_id,
        sequence_no=1, attempt_count=1, status="processed",
    )
    receipt.payload_sha256 = hashlib.sha256(event.model_dump_json().encode()).hexdigest()
    db.scalar.side_effect = [source, 1, receipt, source, None, receipt]
    fields = {"event_id": event.event_id, "payload": event.model_dump_json()}
    corrected = event_consumer.process_message(sessions, "2-0", fields)
    duplicate = event_consumer.process_message(sessions, "3-0", fields)
    assert corrected.acknowledge and corrected.evaluation_count == 1
    assert duplicate.acknowledge and duplicate.duplicate and duplicate.dead_letter is None
    evaluate.assert_called_once_with(db, receipt=receipt, event=source)
    db.execute.assert_called_once()


def test_replay_locks_receipt_but_reads_immutable_history_without_row_lock():
    from datetime import datetime, timezone
    from unittest.mock import Mock

    from sqlalchemy.dialects import postgresql

    from src.db.models import EvaluationRun, ProcessingReceipt, VoiceEvent
    from src.policies import processing

    db = Mock()
    now = datetime.now(timezone.utc)
    source = VoiceEvent(
        event_id="evt", tenant_id="t", conversation_id="c", sequence_no=1,
        text="canonical", occurred_at=now,
    )
    db.scalar.side_effect = [ProcessingReceipt(event_id="evt"), source]
    policy = SimpleNamespace(policy_id="p", version=1)
    history = EvaluationRun(policy_id="p", policy_version=1, run_number=3, status="failed")
    results = [Mock(), Mock(), Mock()]
    for result, row in zip(results, (policy, source, history), strict=True):
        result.all.return_value = [row]
    db.scalars.side_effect = results
    # Exercise the failed-run writer deterministically, without invoking a real policy.
    from unittest.mock import patch
    with patch.object(processing, "_definition", side_effect=ValueError("invalid policy")):
        assert processing.replay_event_evaluations(db, event_id="evt") == 1
    dialect = postgresql.dialect()
    receipt_query = str(db.scalar.call_args_list[0].args[0].compile(dialect=dialect))
    history_query = str(db.scalars.call_args_list[-1].args[0].compile(dialect=dialect))
    assert "FROM processing_receipts" in receipt_query and "FOR UPDATE" in receipt_query
    assert "FROM evaluation_runs" in history_query and "FOR UPDATE" not in history_query
    new_run = db.add.call_args.args[0]
    assert new_run.status == "failed" and new_run.run_number == 4


def test_huge_failure_counts_and_malformed_stream_ids(caplog):
    for count in (1026, 1000000, 10**100):
        assert event_consumer.retry_delay(count) == event_consumer.settings.consumer_backoff_max_seconds
    largest = str(2**64 - 1)
    assert event_consumer._checked_message_id(f"{largest}-{largest}".encode()) == f"{largest}-{largest}"
    for value in (b"\xff", b"1-", "01-0", "9" * 5000 + "-0", f"0-{2**64}", f"{2**64}-0", "secret"):
        assert event_consumer._checked_message_id(value) is None
    assert "secret" not in caplog.text


def test_bad_stream_entries_never_reserve_receipts_or_leak_payload(caplog):
    from unittest.mock import MagicMock

    from src.workers.event_consumer import ConsumerCounters, _process_and_ack

    sessions = MagicMock()
    db = sessions.begin.return_value.__enter__.return_value
    client = MagicMock()
    for fields in ({b"payload": b"private\xff"}, {b"\xff": b"private"}, {"payload": 123},
                   {"payload": "private"}, {"payload": "[]"}):
        _process_and_ack(client, sessions, "1-0", fields, ConsumerCounters())
    assert client.xack.call_count == client.xadd.call_count == db.execute.call_count == 5
    db.scalar.assert_not_called()
    assert "private" not in caplog.text and "consumer_dead_letter" in caplog.text
    assert len({call.args[1]["delivery_key"] for call in client.xadd.call_args_list}) == 5


def test_missing_or_empty_event_ids_cannot_enter_processing():
    import json
    from unittest.mock import MagicMock

    sessions = MagicMock()
    db = sessions.begin.return_value.__enter__.return_value
    event = dict(tenant_id="t", conversation_id="c", agent_id="a", sequence_no=1,
                 speaker="agent", text="private", occurred_at="2026-01-01T00:00:00Z",
                 received_at="2026-01-01T00:00:00Z")
    for outer, inner in [({}, {"event_id": "evt"}), ({"event_id": ""}, {"event_id": "evt"}),
                         ({"event_id": "evt"}, {}), ({"event_id": "evt"}, {"event_id": ""})]:
        outcome = event_consumer.process_message(sessions, "1-0", {**outer, "payload": json.dumps(event | inner)})
        assert outcome.acknowledge and outcome.dead_letter
    db.scalar.assert_not_called()
    assert db.execute.call_count == 4


def test_binary_client_and_url_override(monkeypatch):
    import pytest

    monkeypatch.setattr(event_consumer.settings, "redis_url", "redis://localhost:6379/15")
    with event_consumer.create_redis_client() as client:
        assert not client.connection_pool.get_encoder().decode_responses
    monkeypatch.setattr(event_consumer.settings, "redis_url", "redis://localhost:6379/15?decode_responses=True")
    with pytest.raises(ValueError, match="binary response"):
        event_consumer.create_redis_client()


def test_invalid_pending_id_does_not_block_later_entry(monkeypatch):
    from unittest.mock import Mock

    client = FakeRedis()
    client.xautoclaim = Mock(return_value=(b"0-0", [(b"9" * 5000 + b"-0", {}), (b"2-0", {})], []))
    process = Mock()
    monkeypatch.setattr(event_consumer, "_process_and_ack", process)
    counters = event_consumer.ConsumerCounters()
    assert event_consumer.recover_pending(client, "worker", None, counters) == "0-0"
    process.assert_called_once_with(client, None, "2-0", {}, counters)


def test_collision_retry_uses_same_secondary_key_and_never_overwrites_other_evidence():
    from unittest.mock import MagicMock
    from sqlalchemy.dialects import postgresql

    sessions = MagicMock()
    db = sessions.begin.return_value.__enter__.return_value
    db.execute.return_value.scalar_one_or_none.side_effect = [None, 2, None, 2]
    for _ in range(2):
        result = event_consumer.process_message(sessions, "1-0", {"payload": "invalid"})
        assert result.acknowledge
    key = result.dead_letter["delivery_key"]
    statements = [call.args[0].compile(dialect=postgresql.dialect()) for call in db.execute.call_args_list]
    assert [stmt.params["stream_message_id"] for stmt in statements] == ["1-0", key] * 2
    for stmt in statements:
        conflict = str(stmt).split("DO UPDATE SET")[1]
        assert "WHERE" in conflict and "event_metadata ->>" in conflict
        assert "payload_sha256 =" not in conflict and "event_metadata =" not in conflict
