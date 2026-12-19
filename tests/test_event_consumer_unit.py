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


def test_dead_letter_stream_is_not_trimmed(monkeypatch):
    class DeadLetterRedis(FakeRedis):
        def __init__(self):
            super().__init__()
            self.append_options = None

        def xadd(self, stream, fields, **kwargs):
            self.append_options = (stream, fields, kwargs)
            return "2-0"

    client = DeadLetterRedis()
    outcome = SimpleNamespace(
        dead_letter={"event_id": "bad-event"}, duplicate=False,
        completed_evaluation_count=0, pending_evaluation_count=0,
        failed_evaluation_count=0, evaluation_count=0, pending_evaluation=False,
    )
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
