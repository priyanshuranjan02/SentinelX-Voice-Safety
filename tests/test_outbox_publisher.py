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
    claims = [(i, f"evt-{i}", f"token-{i}", {"i": i, "event_id": f"evt-{i}"}) for i in range(4)]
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
            return "1-0"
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
    claims = [(i, f"evt-{i}", f"token-{i}", {"i": i, "event_id": f"evt-{i}"}) for i in range(3)]
    released = []

    class RedisOK:
        def eval(self, *_args, **_kwargs):
            return "1-0"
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
            return "1-0"
        def close(self):
            pass

    monkeypatch.setattr(publisher, "claim_pending_batch", lambda _n: [claim])
    monkeypatch.setattr(publisher, "renew_claim", lambda *_args: True)
    monkeypatch.setattr(publisher, "release_claims", lambda *_args, **_kwargs: 0)
    monkeypatch.setattr(publisher, "acknowledge_claim", lambda *_args: False)
    assert publisher.publish_pending_batch(redis_client=RecordingRedis()) == 0
    assert len(published) == 1 and published[0]["event_id"] == "evt-1"


def test_stale_ack_stops_batch_without_releasing_stale_current_claim(monkeypatch):
    claims = [(i, f"evt-{i}", f"token-{i}", {"i": i, "event_id": f"evt-{i}"}) for i in range(3)]
    published, released = [], []

    class RecordingRedis:
        def eval(self, _script, _key_count, _stream, _index, event_id, _payload):
            published.append(event_id)
            return "1-0"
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

    monkeypatch.setattr(publisher, "SessionLocal", FakeDB)
    monkeypatch.setattr(publisher, "log_outbox_health", lambda _: None)
    monkeypatch.setattr(publisher, "reconcile_published_batch", lambda *a, **kw: (None, 0))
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
    claims = [(1, "bad", "t1", {"event_id": "bad", "x": 1}), (2, "good", "t2", {"event_id": "good", "x": 2})]
    published, failures = [], []
    claims[0] = (1, "bad", "t1", {"event_id": "bad", "bad": object()})

    class SelectiveRedis:
        def eval(self, _script, _key_count, _stream, _index, event_id, _payload):
            if event_id == "bad":
                raise ResponseError("ERR invalid event payload")
            published.append(event_id)
            return "1-0"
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
    claims = [(1, "evt-1", "t1", {"event_id": "evt-1", "x": 1}), (2, "evt-2", "t2", {"event_id": "evt-2", "x": 2})]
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
            return "1-0"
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
    assert publisher.ensure_event_published(RedisCapture(), "evt-1", {"event_id": "evt-1", "text": "safe"}) == "1-0"
    assert calls[0][0] == publisher.ENSURE_EVENT_SCRIPT
    assert calls[0][1:4] == (2, "test:stream", "test:stream:event-index")
    assert calls[0][4] == "evt-1"
    assert "MAXLEN" not in calls[0][0]

def _delivery(event_id="evt"):
    now = datetime(2026, 1, 1, tzinfo=timezone.utc)
    event = publisher.CanonicalVoiceEvent(
        event_id=event_id, tenant_id="t", conversation_id="c", agent_id="agent", sequence_no=1,
        speaker="agent", text="private transcript", occurred_at=now, received_at=now,
    )
    return event.model_dump(mode="json"), publisher.VoiceEvent(**event.model_dump())


@pytest.mark.parametrize("fault", ["missing", "text", "tenant_id", "event_id", "malformed"])
def test_reconciliation_repeatedly_rejects_invalid_source_without_appending(monkeypatch, caplog, fault):
    from unittest.mock import Mock

    payload, source = _delivery()
    if fault == "missing":
        source = None
    elif fault == "malformed":
        del payload["received_at"]
    else:
        payload[fault] = "changed"
    db = FakeDB()
    db.execute = Mock(return_value=FakeResult([(9, "evt", payload, None, source)]))
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    client = Mock()
    for _ in range(2):
        assert publisher.reconcile_published_batch(client) == (9, 0)
    assert not client.mock_calls
    assert len(caplog.records) == 2
    assert all(record.record_id == 9 and record.reason for record in caplog.records)
    assert "outbox_integrity_review" in caplog.text
    assert "private transcript" not in caplog.text


@pytest.mark.parametrize("fault", ["missing", "mismatch", "valid"])
def test_forced_repair_rechecks_source_after_cursor_check(monkeypatch, caplog, fault):
    from unittest.mock import Mock

    payload, original = _delivery()
    _, current = _delivery()
    if fault == "missing":
        current = None
    elif fault == "mismatch":
        current.text = "different"
    db = FakeDB()
    db.execute = Mock(return_value=FakeResult([(7, "evt", payload, None, original)]))
    db.scalar = Mock(side_effect=[None, current])
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    client = Mock()
    client.eval.side_effect = ["10-0", "11-0"]
    client.xinfo_groups.return_value = [
        {"name": publisher.settings.consumer_group_name, "last-delivered-id": "10-0"},
    ]
    client.xpending_range.return_value = []
    assert publisher.reconcile_published_batch(client) == (7, int(fault == "valid"))
    if fault == "valid":
        assert client.eval.call_count == 2
        assert client.eval.call_args.args[-1] == "10-0"
    else:
        assert client.eval.call_count == 1
        assert "outbox_integrity_review" in caplog.text
        assert "outbox_skipped_entry_repaired" not in caplog.text


@pytest.mark.parametrize("cursor,pending,outcomes,repair", [
    ("9-0", False, [], False),
    ("10-0", True, [], False),
    ("10-0", False, ["processed"], False),
    ("11-0", False, [None, 1], False),
    ("11-0", False, [None, None], True),
])
def test_repair_only_skipped_without_durable_outcome(monkeypatch, cursor, pending, outcomes, repair):
    from unittest.mock import Mock

    client = Mock()
    client.xinfo_groups.return_value = [{"name": publisher.settings.consumer_group_name,
                                        "last-delivered-id": cursor}]
    client.xpending_range.return_value = [1] if pending else []
    db = FakeDB()
    payload, source = _delivery()
    if outcomes == [None, 1]:
        db.result_batches.append([_terminal(payload)])
    db.scalar = Mock(side_effect=[None, source] if repair else outcomes[:1])
    client.eval.return_value = "11-0"
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    publisher._repair_skipped_entry(client, "evt", payload, "10-0")
    assert db.scalar.call_count + len(db.statements) == len(outcomes) + int(repair)
    assert client.eval.call_count == int(repair)
    if repair:
        assert client.eval.call_args.args[-1] == "10-0"


def test_reconciliation_bad_entry_does_not_block_next_record(monkeypatch, caplog):
    from unittest.mock import Mock

    a, source_a = _delivery("a")
    b, source_b = _delivery("b")
    db = FakeDB()
    db.execute = Mock(return_value=FakeResult([(1, "a", a, "processed", source_a), (2, "b", b, "processed", source_b)]))
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    client = Mock()
    client.eval.side_effect = [ResponseError("bad index"), "2-0"]
    stats = publisher.ReconciliationStats()
    assert publisher.reconcile_published_batch(client, through_id=2, stats=stats) == (2, 1)
    assert (stats.examined, stats.reconciled, stats.errors) == (2, 1, 1)
    assert client.eval.call_count == 2
    assert "outbox_reconciliation_failed record_id=1" in caplog.text
    query = str(compiled(db.execute.call_args.args[0]))
    assert "outbox_records.id <=" in query
    assert "LEFT OUTER JOIN voice_events ON voice_events.event_id = outbox_records.event_id" in query
    client.xinfo_groups.assert_not_called()  # Processed receipts never trigger forced delivery.


def test_reconciliation_transport_failure_retries_same_page(monkeypatch):
    from unittest.mock import Mock

    db = FakeDB()
    payload, source = _delivery()
    db.execute = Mock(return_value=FakeResult([(4, "evt", payload, "processed", source)]))
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    client = Mock()
    client.eval.side_effect = [publisher.RedisTimeoutError(), "4-0"]
    with pytest.raises(publisher.RedisTimeoutError):
        publisher.reconcile_published_batch(client, after_id=3)
    assert publisher.reconcile_published_batch(client, after_id=3) == (4, 1)
    assert client.eval.call_args_list[0] == client.eval.call_args_list[1]


def test_health_snapshot_exposes_missing_receipts(monkeypatch, caplog):
    from unittest.mock import Mock

    db = FakeDB()
    oldest = datetime.now(timezone.utc)
    db.execute = Mock(side_effect=[FakeResult([]), Mock(one=lambda: (2, oldest, 1)),
                                   Mock(one=lambda: (3, 4)), Mock(one=lambda: (5, 6))])
    db.scalar = Mock(side_effect=[0, None])
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    client = Mock()
    client.xlen.return_value = 4
    client.xpending.return_value = {"pending": 0}
    with caplog.at_level("INFO"):
        publisher.log_outbox_health(client)
    assert '"published_without_receipt": 2' in caplog.text
    assert '"published_with_unsuccessful_receipt": 1' in caplog.text
    assert '"dead_lettered_receipts": 3' in caplog.text
    assert '"failed_evaluation_receipts": 4' in caplog.text
    assert '"integrity_dead_letters_total": 5' in caplog.text
    assert '"exhausted_dead_letters_total": 6' in caplog.text
    assert oldest.isoformat() in caplog.text


@pytest.mark.parametrize("status,evaluation,error,expected", [
    ("processed", "evaluated", None, "processed"),
    ("processed", "no_active_policy", None, "processed"),
    ("processed_with_errors", "failed", None, "review"),
    ("processed", "failed", None, "review"),
    ("dead_lettered", "not_started", "canonical_event_mismatch", None),
    ("dead_lettered", "not_started", "other", "review"),
])
def test_receipt_disposition_requires_success_or_audited_recovery(monkeypatch, status, evaluation, error, expected):
    from unittest.mock import Mock

    from sqlalchemy import select
    from sqlalchemy.orm import sessionmaker

    with _receipt_tables() as (engine, receipts, letters, _runs):
        with engine.begin() as db:
            db.execute(receipts.insert().values(
                event_id="evt", tenant_id="t", conversation_id="c", sequence_no=1,
                first_stream_message_id="1-0", payload_sha256="a" * 64,
                status=status, evaluation_status=evaluation, error_class=error, error_detail="mismatch",
            ))
            query = select(publisher._receipt_disposition()).where(
                publisher.ProcessingReceipt.event_id == "evt",
            )
            if status == "dead_lettered":
                assert db.execute(query).scalar_one() == "review"
            db.execute(letters.insert().values(
                stream_message_id="1-0", event_id="evt", error_class="canonical_event_mismatch",
                error_detail="mismatch", payload_sha256="b" * 64, tenant_id="t", conversation_id="c", sequence_no=1,
            ))
            assert db.execute(query).scalar_one() == expected

        payload, source = _delivery()
        sessions = sessionmaker(bind=engine)
        # SQLite drops timezone offsets. Substitute only the authoritative row.
        original_scalar = sessions.class_.scalar

        def scalar(session, statement):
            if statement.column_descriptions[0]["entity"] is publisher.VoiceEvent:
                return source
            return original_scalar(session, statement)

        monkeypatch.setattr(sessions.class_, "scalar", scalar)
        monkeypatch.setattr(publisher, "SessionLocal", sessions)
        client = Mock()
        client.xinfo_groups.return_value = [
            {"name": publisher.settings.consumer_group_name, "last-delivered-id": "1-0"},
        ]
        client.xpending_range.return_value = []
        client.eval.return_value = "2-0"
        publisher._repair_skipped_entry(client, "evt", payload, "1-0")
        assert client.eval.call_count == int(expected is None)


@contextmanager
def _receipt_tables():
    import json

    from sqlalchemy import Column, Integer, JSON, MetaData, String, Table, create_engine, event

    metadata = MetaData()
    receipts = publisher.ProcessingReceipt.__table__.to_metadata(metadata)
    letters = publisher.ConsumerDeadLetter.__table__.to_metadata(metadata)
    letters.c.event_metadata.type = JSON()
    runs = Table("evaluation_runs", metadata, Column("id", Integer, primary_key=True),
                 Column("event_id", String), Column("status", String))
    engine = create_engine("sqlite://")

    # Only emulate JSONB inspection for local query tests. PostgreSQL locking
    # and permissions are tested separately against the disposable service.
    @event.listens_for(engine, "connect")
    def json_helpers(connection, _record):
        connection.create_function("jsonb_typeof", 1, lambda raw: "object" if isinstance(json.loads(raw), dict) else "other")
        connection.create_function("jsonb_exists", 2, lambda raw, key: key in json.loads(raw))

    try:
        metadata.create_all(engine)
        yield engine, receipts, letters, runs
    finally:
        engine.dispose()


@pytest.mark.parametrize("conflict", [
    {"tenant_id": "other"}, {"conversation_id": "other"}, {"sequence_no": 2},
    {"tenant_id": None}, {"event_id": "other"}, {"stream_message_id": "2-0"},
    {"error_detail": "other"}, {"event_metadata": {"receipt_recovery": {}}},
    {"payload_sha256": "x" * 64},
])
def test_recovery_rejects_inconsistent_evidence(conflict):
    from sqlalchemy import select

    with _receipt_tables() as (engine, receipts, letters, _runs), engine.begin() as db:
        db.execute(receipts.insert().values(
            event_id="evt", tenant_id="t", conversation_id="c", sequence_no=1,
            first_stream_message_id="1-0", payload_sha256="a" * 64, status="dead_lettered",
            evaluation_status="not_started", error_class="canonical_event_mismatch", error_detail="mismatch",
        ))
        db.execute(letters.insert().values({
            "stream_message_id": "1-0", "event_id": "evt", "error_class": "canonical_event_mismatch",
            "error_detail": "mismatch", "payload_sha256": "b" * 64, "tenant_id": "t",
            "conversation_id": "c", "sequence_no": 1, **conflict,
        }))
        assert db.execute(select(publisher._receipt_disposition())).scalar_one() == "review"


@pytest.mark.parametrize("status", ["failed", "completed", "pending_evidence"])
def test_any_evaluation_for_this_event_blocks_recovery(status):
    from sqlalchemy import select

    with _receipt_tables() as (engine, receipts, letters, runs), engine.begin() as db:
        db.execute(receipts.insert().values(
            event_id="evt", tenant_id="t", conversation_id="c", sequence_no=1,
            first_stream_message_id="1-0", payload_sha256="a" * 64, status="dead_lettered",
            evaluation_status="not_started", error_class="canonical_event_mismatch", error_detail="mismatch",
        ))
        db.execute(letters.insert().values(
            stream_message_id="1-0", event_id="evt", error_class="canonical_event_mismatch",
            error_detail="mismatch", payload_sha256="b" * 64, tenant_id="t", conversation_id="c", sequence_no=1,
        ))
        query = select(publisher._receipt_disposition())
        db.execute(runs.insert().values(event_id="unrelated", status=status))
        assert db.execute(query).scalar_one() is None
        db.execute(runs.insert().values(event_id="evt", status=status))
        assert db.execute(query).scalar_one() == "review"


def _terminal(payload):
    from src.workers.delivery import canonical_digest

    return publisher.ConsumerDeadLetter(
        event_id="evt", error_class=publisher.EXHAUSTED, stream_message_id="99-0",
        event_metadata={"canonical_sha256": canonical_digest(publisher.CanonicalVoiceEvent.model_validate(payload))},
    )


@pytest.mark.parametrize("corrupt", [True, False])
def test_terminal_evidence_survives_stream_loss_but_corrupt_copy_cannot_suppress(monkeypatch, corrupt):
    from unittest.mock import Mock

    payload, source = _delivery()
    letter = _terminal({**payload, "text": "different"} if corrupt else payload)
    db = FakeDB([[letter], [letter]])
    db.execute = Mock(return_value=FakeResult([(1, "evt", payload, None, source)]))
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    client = Mock()
    client.eval.return_value = "1-0"
    client.xinfo_groups.return_value = []
    for _ in range(2):
        assert publisher.reconcile_published_batch(client) == (1, int(corrupt))
    assert client.eval.call_count == 2 * int(corrupt)


@pytest.mark.parametrize("event_id,payload", [(None, {}), ("", {"event_id": ""}), ("evt", {}), ("evt", {"event_id": ""})])
def test_missing_event_identity_never_published(event_id, payload):
    from unittest.mock import Mock

    client = Mock()
    with pytest.raises(ValueError):
        publisher.ensure_event_published(client, event_id, payload)
    client.eval.assert_not_called()
    assert not publisher._valid_repair_source(event_id, payload, _delivery()[1])


def test_huge_publisher_failure_counts_saturate():
    for count in (1026, 1000000, 10**100):
        assert publisher.retry_delay(count) == publisher.settings.outbox_backoff_max_seconds


def test_redis_health_failure_is_visible_without_error_body(monkeypatch, caplog):
    from unittest.mock import Mock

    db = FakeDB()
    db.execute = Mock(side_effect=[FakeResult([]), Mock(one=lambda: (0, None, 0)),
                                   Mock(one=lambda: (0, 0)), Mock(one=lambda: (0, 0))])
    db.scalar = Mock(side_effect=[0, None])
    monkeypatch.setattr(publisher, "SessionLocal", lambda: db)
    client = Mock()
    client.xlen.side_effect = publisher.RedisConnectionError("private transcript")
    publisher.log_outbox_health(client)
    assert '"redis_health_query_failed": true' in caplog.text
    assert '"redis_stream_length": null' in caplog.text
    assert "private transcript" not in caplog.text


def test_terminal_claim_retry_does_not_publish_after_lease_loss(monkeypatch):
    payload, _ = _delivery()
    row = FakeRecord(event_id="evt", payload=payload)
    db = FakeDB([[row], [], [_terminal(payload)]])
    monkeypatch.setattr(publisher.SessionLocal, "begin", lambda: db)
    assert publisher.claim_pending_batch(2) == []
    assert row.status == "failed" and row.last_error == publisher.EXHAUSTED
    assert row.claim_token is row.claimed_until is None


def test_legacy_terminal_evidence_requires_matching_wire_digest():
    import hashlib
    import json

    payload, _ = _delivery()
    letter = _terminal(payload)
    letter.event_metadata = {}
    wire = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    letter.payload_sha256 = hashlib.sha256(wire).hexdigest()
    assert publisher.terminal_match([letter], "evt", payload) is letter
    assert publisher.terminal_match([letter], "evt", {**payload, "text": "changed"}) is None
    letter.event_metadata = {"canonical_sha256": None}
    assert publisher.terminal_match([letter], "evt", payload) is None
