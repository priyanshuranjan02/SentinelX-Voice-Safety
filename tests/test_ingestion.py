from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException
from sqlalchemy.exc import IntegrityError

from src.api.routes.events import ingest_event
from src.schemas.events import VoiceEventIn
from src.facts.credentials import ProducerPrincipal


def event(**overrides):
    data = {
        "event_id": "evt-1", "tenant_id": "t1", "conversation_id": "c1",
        "agent_id": "a1", "sequence_no": 1, "speaker": "agent", "text": "hello",
        "occurred_at": "2026-12-03T12:00:00Z",
    }
    data.update(overrides)
    return VoiceEventIn(**data)


class FakeDB:
    def __init__(self, existing=None, commit_error=None, recovery_existing=None):
        self.existing = existing
        self.commit_error = commit_error
        self.recovery_existing = recovery_existing
        self.added = []
        self.rolled_back = False

    def scalar(self, query):
        entity = query.column_descriptions[0].get("entity")
        if getattr(entity, "__name__", None) == "Conversation":
            return type("Conversation", (), {"status": "active"})()
        if self.rolled_back:
            return self.recovery_existing
        return self.existing

    def execute(self, query):
        if getattr(query, "is_insert", False) and query.table.name == "conversations":
            return type("Result", (), {"rowcount": 1})()
        if "min(voice_events.sequence_no)" in str(query).lower():
            event_row = next(row for row in self.added if hasattr(row, "sequence_no"))
            return type(
                "Result", (), {"one": lambda _self: (event_row.sequence_no, event_row.sequence_no, 1)}
            )()
        if getattr(query, "is_update", False) and query.table.name == "conversations":
            return type("Result", (), {"rowcount": 1})()
        raise AssertionError(f"FakeDB received an unexpected statement: {query}")

    def add(self, row):
        self.added.append(row)

    def flush(self):
        pass

    def commit(self):
        if self.commit_error:
            raise self.commit_error
        self.existing = self.added[0]

    def rollback(self):
        self.rolled_back = True


def persisted_event(payload):
    return type("Persisted", (), {**payload.model_dump(), "schema_version": 1, "event_type": "transcript.segment"})()


def call_ingest(payload, db, *, producer=None):
    principal = producer or ProducerPrincipal("pc_test", payload.tenant_id, payload.agent_id)
    request = SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(redis_client=object())),
        client=SimpleNamespace(host="127.0.0.1"),
    )
    with patch("src.api.routes.events.authenticate_producer", return_value=principal), patch(
        "src.api.routes.events.consume_limit"
    ):
        return ingest_event(payload, request, authorization="Bearer token", db=db)


def test_identical_retry_returns_duplicate():
    payload = event()
    result = call_ingest(payload, FakeDB(existing=persisted_event(payload)))
    assert result.status == "duplicate"


def test_ingestion_persists_canonical_envelope_and_server_received_at():
    db = FakeDB()
    result = call_ingest(event(), db)
    assert result.status == "accepted"
    event_row = next(row for row in db.added if hasattr(row, "sequence_no"))
    outbox_row = next(row for row in db.added if hasattr(row, "payload"))
    assert event_row.schema_version == 1
    assert event_row.event_type == "transcript.segment"
    assert event_row.received_at.tzinfo is not None
    assert outbox_row.payload["schema_version"] == 1
    assert outbox_row.payload["event_type"] == "transcript.segment"
    assert outbox_row.payload["received_at"] == event_row.received_at.isoformat().replace("+00:00", "Z")


def test_conflicting_retry_returns_409():
    payload = event()
    db = FakeDB(existing=persisted_event(payload))
    with pytest.raises(HTTPException) as exc:
        call_ingest(event(text="changed"), db)
    assert exc.value.status_code == 409


def test_racing_identical_ingest_resolves_to_duplicate():
    payload = event()
    db = FakeDB(
        commit_error=IntegrityError("insert", {}, Exception("unique")),
        recovery_existing=persisted_event(payload),
    )
    result = call_ingest(payload, db)
    assert db.rolled_back
    assert result.status == "duplicate"


def test_unrelated_commit_integrity_error_rolls_back_and_returns_409():
    db = FakeDB(commit_error=IntegrityError("insert", {}, Exception("other constraint")))
    with pytest.raises(HTTPException) as exc:
        call_ingest(event(), db)
    assert exc.value.status_code == 409
    assert db.rolled_back


def test_naive_timestamp_is_rejected_and_offsets_are_normalized():
    with pytest.raises(ValueError):
        event(occurred_at="2026-12-03T12:00:00")
    value = event(occurred_at="2026-12-03T13:00:00+01:00")
    assert value.occurred_at == datetime(2026, 12, 3, 12, tzinfo=timezone.utc)


def test_tenant_or_agent_spoof_is_rejected_before_event_writes():
    payload = event()
    db = FakeDB()
    with pytest.raises(HTTPException) as exc:
        call_ingest(
            payload,
            db,
            producer=ProducerPrincipal("pc_test", "tenant-b", "agent-b"),
        )
    assert exc.value.status_code == 403
    assert db.added == []
    assert not db.rolled_back
