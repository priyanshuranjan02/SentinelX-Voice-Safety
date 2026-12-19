"""Mocked tests for publisher polling cadence and interruptible waits."""

import pytest

from src.workers import outbox_publisher as publisher


class FakeStopEvent:
    def __init__(self, *, stop_on_wait=True):
        self.stopped = False
        self.waits = []
        self.stop_on_wait = stop_on_wait

    def is_set(self):
        return self.stopped

    def set(self):
        self.stopped = True

    def wait(self, delay):
        self.waits.append(delay)
        if self.stop_on_wait:
            self.stopped = True
        return self.stopped


class FakeRedis:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


def run_poller(monkeypatch, publish):
    event = FakeStopEvent()
    client = FakeRedis()
    calls = []
    monkeypatch.setattr(publisher, "make_redis_client", lambda: client)
    monkeypatch.setattr(publisher, "preflight_runtime_database", lambda: None)
    monkeypatch.setattr(publisher, "engine", type("Engine", (), {"dispose": lambda self: None})())
    monkeypatch.setattr(publisher, "publish_pending_batch", publish(calls, event))
    publisher.main(stop_event=event, redis_client=client, install_signals=False)
    return calls, event, client


def test_full_batch_immediately_polls_again(monkeypatch):
    def factory(calls, event):
        def publish(**_kwargs):
            calls.append("poll")
            if len(calls) == 2:
                event.set()
            return publisher.settings.outbox_batch_size
        return publish

    calls, event, _client = run_poller(monkeypatch, factory)
    assert len(calls) == 2
    assert event.waits == []


@pytest.mark.parametrize("count", [1, 0], ids=["partial", "empty"])
def test_partial_or_empty_batch_waits_for_poll_interval(monkeypatch, count):
    monkeypatch.setattr(publisher.settings, "outbox_poll_interval_seconds", 0.37)

    def factory(calls, _event):
        def publish(**_kwargs):
            calls.append("poll")
            return count
        return publish

    calls, event, _client = run_poller(monkeypatch, factory)
    assert calls == ["poll"]
    assert event.waits == [0.37]
    assert event.is_set()  # wait is interruptible by shutdown


def test_shutdown_interrupts_poll_interval_wait(monkeypatch):
    monkeypatch.setattr(publisher.settings, "outbox_poll_interval_seconds", 5.0)

    def factory(calls, _event):
        def publish(**_kwargs):
            calls.append("poll")
            return 0
        return publish

    calls, event, _client = run_poller(monkeypatch, factory)
    assert calls == ["poll"]
    assert event.waits == [5.0]
    assert event.is_set()


def test_failed_batch_uses_backoff_instead_of_tight_retry(monkeypatch):
    monkeypatch.setattr(publisher.settings, "outbox_backoff_base_seconds", 0.9)
    monkeypatch.setattr(publisher.settings, "outbox_backoff_max_seconds", 3.0)

    def factory(calls, _event):
        def publish(**_kwargs):
            calls.append("poll")
            raise publisher.RedisUnavailable("redis down")
        return publish

    calls, event, _client = run_poller(monkeypatch, factory)
    assert calls == ["poll"]
    assert event.waits == [0.9]
    assert event.is_set()
