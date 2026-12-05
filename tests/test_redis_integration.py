"""Opt-in live Redis Streams test; set TEST_REDIS_URL to a disposable Redis instance."""

import os
import uuid

import pytest
from redis import Redis

from src.core.config import settings

TEST_REDIS_URL = os.getenv("TEST_REDIS_URL")
pytestmark = pytest.mark.skipif(not TEST_REDIS_URL, reason="requires TEST_REDIS_URL Redis endpoint")


def test_stream_xadd_and_approximate_maxlen():
    client = Redis.from_url(TEST_REDIS_URL, decode_responses=True, socket_timeout=2)
    stream = f"sentinelx:test:{uuid.uuid4().hex}"
    try:
        message_id = client.xadd(
            stream,
            {"event_id": "integration-event", "payload": '{"ok":true}'},
            maxlen=settings.redis_stream_maxlen,
            approximate=True,
        )
        entries = client.xrange(stream)
        assert len(entries) == 1
        assert entries[0][0] == message_id
        assert entries[0][1]["event_id"] == "integration-event"
    finally:
        client.delete(stream)
        client.close()
