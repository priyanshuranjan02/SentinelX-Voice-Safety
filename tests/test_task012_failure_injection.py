"""Focused guards for Task 012 failure-injection assertions."""

from types import SimpleNamespace

import pytest

from scripts.task012 import failure_injection


class _SessionStub:
    def __init__(self, count=0):
        self.count = count
        self.queries = []

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def scalar(self, query):
        self.queries.append(query)
        return self.count


def test_postgres_outage_requires_5xx_and_reports_observed_status(monkeypatch):
    compose_calls = []
    session = _SessionStub(count=0)
    responses = iter([(503, {"detail": "database unavailable"}, 1.2),
                      (202, {"status": "accepted"}, 2.3)])
    monkeypatch.setattr(failure_injection, "compose", lambda *args: compose_calls.append(args) or "")
    monkeypatch.setattr(failure_injection, "post_json", lambda *_args, **_kwargs: next(responses))
    monkeypatch.setattr(failure_injection, "wait_for", lambda predicate, **_kwargs: predicate())
    monkeypatch.setattr(failure_injection, "_http_ready", lambda: True)
    monkeypatch.setattr(failure_injection, "Session", lambda: session)
    monkeypatch.setattr(failure_injection, "wait_complete", lambda event_id: SimpleNamespace(status="processed"))
    monkeypatch.setattr(failure_injection, "producer_headers", lambda *_args, **_kwargs: {"Authorization": "Bearer test"})

    result = failure_injection.postgres_outage()

    assert result["http_status_during_outage"] == 503
    assert result["no_partial_canonical_event"] is True
    assert len(session.queries) == 1
    assert ("start", "postgres") in compose_calls


def test_postgres_outage_rejects_non_5xx_status_after_restoring_database(monkeypatch):
    compose_calls = []
    monkeypatch.setattr(failure_injection, "compose", lambda *args: compose_calls.append(args) or "")
    monkeypatch.setattr(failure_injection, "post_json", lambda *_args, **_kwargs: (429, {}, 1.0))
    monkeypatch.setattr(failure_injection, "wait_for", lambda predicate, **_kwargs: predicate())
    monkeypatch.setattr(failure_injection, "_http_ready", lambda: True)
    monkeypatch.setattr(failure_injection, "producer_headers", lambda *_args, **_kwargs: {"Authorization": "Bearer test"})

    with pytest.raises(RuntimeError, match="expected HTTP 5xx.*HTTP 429"):
        failure_injection.postgres_outage()

    assert ("start", "postgres") in compose_calls


def test_pending_recovery_accepts_only_the_expected_event_id():
    matching_read = [("sentinelx:voice-events", [
        ("123-0", {"event_id": "expected-event", "payload": "{}"}),
    ])]

    assert failure_injection._require_expected_pending_message(matching_read, "expected-event") is None


@pytest.mark.parametrize("read", [
    [],
    [("sentinelx:voice-events", [("123-0", {"event_id": "different-event", "payload": "{}"})])],
])
def test_pending_recovery_fails_immediately_for_missing_or_wrong_event(read):
    with pytest.raises(RuntimeError, match="expected pending-recovery event_id.*expected-event"):
        failure_injection._require_expected_pending_message(read, "expected-event")
