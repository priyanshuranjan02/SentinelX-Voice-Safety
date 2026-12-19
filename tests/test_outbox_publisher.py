"""Mocked unit tests; PostgreSQL locking semantics also have opt-in integration tests."""

from contextlib import contextmanager
import threading
import signal
import time
from datetime import datetime, timezone

import pytest
from redis.exceptions import ResponseError
from sqlalchemy.dialects import postgresql

from src.workers import outbox_publisher as publisher


class FakeRecord:
    def __init__(self, record_id=1, event_id="evt-1", payload=None):
        self.id = record_id
        self.event_id = event_id
        self.payload = payload or {"event_id": event_id}
        self.status = "pending"
        self.claim_token = None
        self.claimed_until = None
        self.attempt_count = 0
        self.expired_claim_count = 0
        self.published_at = None
        self.last_error = None


class FakeResult:
    def __init__(self, rows):
        self.rows = rows

    def all(self):
        return self.rows


class FakeDB:
    def __init__(self, result_batches=(), rowcount=0):
        self.result_batches = list(result_batches)
        self.rowcount = rowcount
        self.statements = []
        self.server_time = datetime.now(timezone.utc)

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def scalar(self, statement):
        self.statements.append(statement)
        return self.server_time

    def scalars(self, statement):
        self.statements.append(statement)
        rows = self.result_batches.pop(0) if self.result_batches else []
        return FakeResult(rows)

    def execute(self, statement):
        self.statements.append(statement)
        return type("Result", (), {"rowcount": self.rowcount})()


class FakeSessions:
    def __init__(self, *dbs):
        self.dbs = list(dbs)

    @contextmanager
    def begin(self):
        yield self.dbs.pop(0)


def compiled(statement):
    return statement.compile(dialect=postgresql.dialect())


def test_claim_query_uses_skip_locked_and_recovers_expired_claims(monkeypatch):
    row = FakeRecord()
    row.status = "claimed"
    row.claim_token = "old-token"
    row.claimed_until = datetime(2020, 1, 1, tzinfo=timezone.utc)
    db = FakeDB([[row], []])
    monkeypatch.setattr(publisher, "SessionLocal", FakeSessions(db))
    claims = publisher.claim_pending_batch(5)
    expired_query = str(compiled(db.statements[1]))
    assert "FOR UPDATE SKIP LOCKED" in expired_query
    assert "LIMIT" in expired_query and "clock_timestamp" not in expired_query
    assert row.status == "claimed" and row.claim_token != "old-token"
    assert row.expired_claim_count == 1
    assert "clock_timestamp" in str(compiled(db.statements[0]))
    assert claims[0][2] == row.claim_token


def test_competing_claimers_get_independent_claims(monkeypatch):
    # A mock of rows PostgreSQL returns to two independent SKIP LOCKED transactions.
    first, second = FakeRecord(1, "evt-1"), FakeRecord(2, "evt-2")
    monkeypatch.setattr(
        publisher,
        "SessionLocal",
        FakeSessions(FakeDB([[], [first]]), FakeDB([[], [second]])),
    )
    a = publisher.claim_pending_batch(1)
    b = publisher.claim_pending_batch(1)
    assert {a[0][1], b[0][1]} == {"evt-1", "evt-2"}
    assert a[0][2] != b[0][2]


def test_expired_lease_is_reclaimed_with_new_token():
    row = FakeRecord()
    row.status = "claimed"
    row.claim_token = "old"
    row.claimed_until = datetime(2020, 1, 1, tzinfo=timezone.utc)
    db = FakeDB([[row], []])
    from unittest.mock import patch
    with patch.object(publisher, "SessionLocal", FakeSessions(db)):
        claim = publisher.claim_pending_batch(1)[0]
    assert claim[2] != "old"
    assert row.expired_claim_count == 1
    assert row.attempt_count == 0


def test_claim_queries_are_bounded_and_use_separate_status_paths(monkeypatch):
    row = FakeRecord()
    db = FakeDB([[], [row]])
    monkeypatch.setattr(publisher, "SessionLocal", FakeSessions(db))
    publisher.claim_pending_batch(7)
    expired_sql = str(compiled(db.statements[1]))
    pending_sql = str(compiled(db.statements[2]))
    assert "LIMIT" in expired_sql and "LIMIT" in pending_sql
    assert "status" in expired_sql and "status" in pending_sql
    assert expired_sql.lstrip().upper().startswith("SELECT")
    assert pending_sql.lstrip().upper().startswith("SELECT")
    assert "FOR UPDATE SKIP LOCKED" in pending_sql


def test_stale_acknowledgement_is_rejected():
    db = FakeDB(rowcount=0)
    monkeypatch_sessions = FakeSessions(db)
    # The statement's token and expiry predicates are asserted; DB behavior is integration-tested.
    from unittest.mock import patch
    with patch.object(publisher, "SessionLocal", monkeypatch_sessions):
        assert publisher.acknowledge_claim(1, "old-token") is False
    sql = str(compiled(db.statements[0]))
    assert "claim_token" in sql and "claimed_until" in sql and "clock_timestamp" in sql


def test_current_claim_can_be_acknowledged():
    db = FakeDB(rowcount=1)
    from unittest.mock import patch
    with patch.object(publisher, "SessionLocal", FakeSessions(db)):
        assert publisher.acknowledge_claim(1, "current-token") is True


@pytest.mark.parametrize("failure_index", [0, 2])
def test_redis_unavailable_stops_batch_and_releases_all_remaining(monkeypatch, failure_index):
    claims = [(i, f"evt-{i}", f"token-{i}", {"i": i}) for i in range(4)]
    released, operations = [], []
    xadd_calls = 0

    class BrokenRedis:
        def eval(self, _script, _key_count, _stream, _index, event_id, _payload):
            nonlocal xadd_calls
            current = xadd_calls
            xadd_calls += 1
            operations.append(f"xadd-{event_id}")
            if current == failure_index:
                raise publisher.RedisConnectionError("redis unavailable")
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: claims)
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: True)
    monkeypatch.setattr(
        publisher, "acknowledge_claim", lambda record_id, _token: operations.append(f"ack-{record_id}") or True
    )
    monkeypatch.setattr(
        publisher,
        "release_claims",
        lambda batch, reason, **kwargs: released.append((batch, reason, kwargs)) or len(batch),
    )
    with pytest.raises(publisher.RedisUnavailable):
        publisher.publish_pending_batch(redis_client=BrokenRedis())
    assert sum(operation.startswith("xadd-") for operation in operations) == failure_index + 1
    assert not any(op.startswith("ack-") and int(op.split("-")[1]) >= failure_index for op in operations)
    assert released[0][0] == [(i, f"token-{i}") for i in range(failure_index, 4)]
    assert released[0][2]["count_failure"] is False


def test_acknowledgement_failure_releases_current_and_unprocessed_claims(monkeypatch):
    claims = [(i, f"evt-{i}", f"token-{i}", {"i": i}) for i in range(3)]
    released = []

    class RedisOK:
        def eval(self, *_args, **_kwargs):
            pass
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: claims)
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: True)
    monkeypatch.setattr(publisher, "acknowledge_claim", lambda *_args: (_ for _ in ()).throw(OSError("postgres down")))
    monkeypatch.setattr(publisher, "release_claims", lambda batch, reason, **kwargs: released.append(batch) or len(batch))
    with pytest.raises(publisher.AcknowledgementFailure):
        publisher.publish_pending_batch(redis_client=RedisOK())
    assert released == [[(0, "token-0"), (1, "token-1"), (2, "token-2")]]


def test_publish_before_ack_crash_can_republish(monkeypatch):
    claim = (1, "evt-1", "token", {"event_id": "evt-1"})
    published = []

    class RecordingRedis:
        def eval(self, _script, _key_count, _stream, _index, event_id, payload):
            published.append({"event_id": event_id, "payload": payload})
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: [claim])
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: True)
    monkeypatch.setattr(publisher, "release_claims", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(publisher, "acknowledge_claim", lambda *_args: False)
    assert publisher.publish_pending_batch(redis_client=RecordingRedis()) == 0
    assert len(published) == 1 and published[0]["event_id"] == "evt-1"


def test_stale_ack_stops_batch_without_releasing_stale_current_claim(monkeypatch):
    claims = [(i, f"evt-{i}", f"token-{i}", {"i": i}) for i in range(3)]
    published, released = [], []

    class RecordingRedis:
        def eval(self, _script, _key_count, _stream, _index, event_id, _payload):
            published.append(event_id)
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: claims)
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: True)
    monkeypatch.setattr(publisher, "acknowledge_claim", lambda *_args: False)
    monkeypatch.setattr(
        publisher, "release_claims", lambda batch, *_args, **_kwargs: released.append(batch) or len(batch)
    )
    assert publisher.publish_pending_batch(redis_client=RecordingRedis()) == 0
    assert published == ["evt-0"]
    assert released == [[(1, "token-1"), (2, "token-2")]]


def test_stale_publisher_cannot_release_another_publishers_claim():
    db = FakeDB(rowcount=0)
    from unittest.mock import patch
    with patch.object(publisher, "SessionLocal", FakeSessions(db)):
        assert publisher.release_claim(7, "stale-token", "late failure") is False
    sql = str(compiled(db.statements[0]))
    assert "claim_token" in sql and "claimed_until" in sql and "clock_timestamp" in sql


def test_poison_record_is_bounded_and_failed_rows_are_not_claimed(monkeypatch):
    monkeypatch.setattr(publisher.settings, "outbox_max_attempts", 3)
    db = FakeDB(rowcount=1)
    from unittest.mock import patch
    with patch.object(publisher, "SessionLocal", FakeSessions(db)):
        publisher.release_claim(1, "token", "bad payload")
    release_sql = compiled(db.statements[0])
    assert "attempt_count" in str(release_sql)
    assert "failed" in release_sql.params.values()
    assert "clock_timestamp" in str(release_sql)


def test_safe_release_does_not_consume_delivery_retry_budget():
    db = FakeDB(rowcount=1)
    from unittest.mock import patch
    with patch.object(publisher, "SessionLocal", FakeSessions(db)):
        publisher.release_claims([(1, "token")], "worker delay", count_failure=False)
    sql = str(compiled(db.statements[0]))
    assert "attempt_count" in sql and "clock_timestamp" in sql
    query = compiled(db.statements[0])
    increment_parameters = [value for key, value in query.params.items() if key.startswith("attempt_count_")]
    assert 0 in increment_parameters


def test_retry_delay_is_exponential_and_capped(monkeypatch):
    monkeypatch.setattr(publisher.settings, "outbox_backoff_base_seconds", 1.0)
    monkeypatch.setattr(publisher.settings, "outbox_backoff_max_seconds", 4.0)
    assert [publisher.retry_delay(i) for i in range(1, 6)] == [1.0, 2.0, 4.0, 4.0, 4.0]


def test_poller_reuses_and_closes_redis_client_and_stops_claiming(monkeypatch):
    calls = []
    event = threading.Event()

    class Client:
        closed = False
        def close(self):
            self.closed = True

    client = Client()
    monkeypatch.setattr(publisher, "make_redis_client", lambda: client)
    monkeypatch.setattr(publisher, "preflight_runtime_database", lambda: None)
    monkeypatch.setattr(publisher, "engine", type("Engine", (), {"dispose": lambda self: None})())
    monkeypatch.setattr(publisher.settings, "outbox_poll_interval_seconds", 0.01)

    def one_poll(**kwargs):
        calls.append(kwargs["redis_client"])
        if len(calls) == 2:
            event.set()
        return 1

    monkeypatch.setattr(publisher, "publish_pending_batch", one_poll)
    publisher.main(stop_event=event, install_signals=False)
    assert calls == [client, client]
    assert client.closed


def test_empty_batch_does_not_call_redis(monkeypatch):
    class NoRedis:
        def eval(self, *_args, **_kwargs):
            raise AssertionError("must not publish without claims")

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: [])
    assert publisher.publish_pending_batch(redis_client=NoRedis()) == 0


def test_shutdown_prevents_claiming_and_closes_resources(monkeypatch):
    event = threading.Event()
    event.set()
    client = type("Client", (), {"closed": False, "close": lambda self: setattr(self, "closed", True)})()
    monkeypatch.setattr(publisher, "make_redis_client", lambda: client)
    monkeypatch.setattr(publisher, "preflight_runtime_database", lambda: None)
    monkeypatch.setattr(publisher, "engine", type("Engine", (), {"dispose": lambda self: None})())
    monkeypatch.setattr(
        publisher,
        "claim_pending_batch",
        lambda *_args: (_ for _ in ()).throw(AssertionError("claimed after shutdown")),
    )
    publisher.main(stop_event=event, install_signals=False)
    assert client.closed


def test_sigterm_sets_shutdown_event_and_deadline(monkeypatch):
    handlers = {}

    def fake_signal(sig, handler):
        old = handlers.get(sig, "old")
        handlers[sig] = handler
        return old

    monkeypatch.setattr(publisher.signal, "signal", fake_signal)
    stop_event = threading.Event()
    previous, deadline = publisher._install_signal_handlers(stop_event)
    assert set(previous) == {signal.SIGTERM, signal.SIGINT}
    handlers[signal.SIGTERM](signal.SIGTERM, None)
    assert stop_event.is_set()
    assert deadline[0] is not None


def test_record_serialization_failure_spends_retry_without_stalling_newer_events(monkeypatch):
    claims = [(1, "bad", "t1", {"x": 1}), (2, "good", "t2", {"x": 2})]
    published, failures = [], []
    claims[0] = (1, "bad", "t1", {"bad": object()})

    class SelectiveRedis:
        def eval(self, _script, _key_count, _stream, _index, event_id, _payload):
            if event_id == "bad":
                raise ResponseError("ERR invalid event payload")
            published.append(event_id)
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: claims)
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: True)
    monkeypatch.setattr(publisher, "release_claim", lambda *args, **kwargs: failures.append((args, kwargs)) or True)
    monkeypatch.setattr(publisher, "acknowledge_claim", lambda *_args: True)
    assert publisher.publish_pending_batch(redis_client=SelectiveRedis()) == 2
    assert published == ["good"]
    assert failures[0][1].get("count_failure", True) is not False


def test_redis_response_error_is_infrastructure_failure(monkeypatch):
    claims = [(1, "evt-1", "t1", {"x": 1}), (2, "evt-2", "t2", {"x": 2})]
    released = []

    class RedisReject:
        def eval(self, *_args, **_kwargs):
            raise ResponseError("WRONGTYPE operation against a key holding the wrong kind of value")
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: claims)
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: True)
    monkeypatch.setattr(
        publisher,
        "release_claims",
        lambda batch, _error, **kwargs: released.append((batch, kwargs)) or len(batch),
    )
    with pytest.raises(publisher.RedisUnavailable):
        publisher.publish_pending_batch(redis_client=RedisReject())
    assert released[0][0] == [(1, "t1"), (2, "t2")]
    assert released[0][1]["count_failure"] is False


def test_slow_redis_operation_has_live_claim_renewed_before_publish(monkeypatch):
    timeline = []
    claim = (1, "evt-1", "token", {"event_id": "evt-1"})

    class SlowRedis:
        def eval(self, *_args, **_kwargs):
            timeline.append("xadd-start")
            time.sleep(0.02)
            timeline.append("xadd-finish")
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: [claim])
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: timeline.append("renew") or True)
    monkeypatch.setattr(publisher, "acknowledge_claim", lambda *_args: True)
    assert publisher.publish_pending_batch(redis_client=SlowRedis()) == 1
    assert timeline[0] == "renew" and timeline[1:] == ["xadd-start", "xadd-finish"]


def test_publish_script_uses_stable_identity_and_never_trims_stream():
    script = publisher.ENSURE_EVENT_SCRIPT
    assert "HGET" in script and "HSET" in script
    assert "XRANGE" in script and "event_id" in script
    assert "XADD" in script
    assert "MAXLEN" not in script


def test_publisher_sends_atomic_reconciliation_script_without_trim_options(monkeypatch):
    calls = []

    class RedisCapture:
        def eval(self, *args):
            calls.append(args)
            return b"1-0"

    monkeypatch.setattr(publisher.settings, "redis_stream_key", "test:stream")
    assert publisher.ensure_event_published(RedisCapture(), "evt-1", {"text": "safe"}) == "1-0"
    assert calls[0][0] == publisher.ENSURE_EVENT_SCRIPT
    assert calls[0][1:4] == (2, "test:stream", "test:stream:event-index")
    assert calls[0][4] == "evt-1"
    assert "MAXLEN" not in calls[0][0]
