"""Opt-in live Redis Streams test; set TEST_REDIS_URL to a disposable Redis instance."""

import json
import os
import uuid
from urllib.parse import urlsplit

import pytest
from redis import Redis

from src.core.config import settings
from src.workers.outbox_publisher import ensure_event_published

TEST_REDIS_URL = os.getenv("TEST_REDIS_URL")
pytestmark = pytest.mark.skipif(not TEST_REDIS_URL, reason="requires TEST_REDIS_URL Redis endpoint")


def test_outbox_reconciliation_is_idempotent_and_repairs_missing_stream_entry(monkeypatch):
    parsed = urlsplit(TEST_REDIS_URL)
    assert parsed.path.rstrip("/") == "/15", "TEST_REDIS_URL must target disposable Redis DB 15"
    client = Redis.from_url(TEST_REDIS_URL, decode_responses=True, socket_timeout=2)
    stream = f"sentinelx:test:{uuid.uuid4().hex}"
    monkeypatch.setattr(settings, "redis_stream_key", stream)
    index = f"{stream}:event-index"
    try:
        event_id = f"event-{uuid.uuid4().hex}"
        first_id = ensure_event_published(client, event_id, {"event_id": event_id, "ok": True})
        duplicate_id = ensure_event_published(client, event_id, {"event_id": event_id, "ok": True})
        entries = client.xrange(stream)
        assert len(entries) == 1
        assert entries[0][0] == first_id == duplicate_id
        assert entries[0][1]["event_id"] == event_id
        client.xdel(stream, first_id)
        recovered_id = ensure_event_published(client, event_id, {"event_id": event_id, "ok": True})
        recovered = client.xrange(stream)
        assert recovered_id != first_id
        assert len(recovered) == 1
        assert recovered[0][1]["event_id"] == event_id
        # A matching ID with different payload is not proof of delivery.
        repaired = ensure_event_published(client, event_id, {"event_id": event_id, "ok": False})
        assert repaired != recovered_id
        assert json.loads(client.xrange(stream, repaired, repaired)[0][1]["payload"]) == {
            "event_id": event_id, "ok": False,
        }
        # Two concurrent scanners observed the same skipped ID.
        replacement = ensure_event_published(client, event_id, {"event_id": event_id, "ok": False}, skipped_id=repaired)
        assert replacement != repaired
        assert ensure_event_published(client, event_id, {"event_id": event_id, "ok": False}, skipped_id=repaired) == replacement
        assert client.xlen(stream) == 3
        client.hset(index, event_id, "9" * 5000 + "-0")
        assert ensure_event_published(client, event_id, {"event_id": event_id}) != replacement
    finally:
        client.delete(stream, index)
        client.close()
