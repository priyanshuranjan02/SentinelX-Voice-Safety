from types import SimpleNamespace
from unittest.mock import patch

import pytest
from fastapi import HTTPException

from src.api.rate_limit import RateLimitExceeded
from src.api.routes.events import ingest_event
from src.facts.credentials import ProducerAuthenticationError, ProducerPrincipal
from src.schemas.events import VoiceEventIn


def event():
    return VoiceEventIn(
        event_id="evt-security", tenant_id="t1", conversation_id="c1", agent_id="a1",
        sequence_no=1, speaker="agent", text="hello", occurred_at="2026-12-03T12:00:00Z",
    )


def request():
    return SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(redis_client=object())),
        client=SimpleNamespace(host="198.51.100.25"),
    )


def test_event_ingestion_rejects_missing_or_invalid_producer_before_writes():
    db = object()
    with patch("src.api.routes.events.consume_limit"), patch(
        "src.api.routes.events.authenticate_producer", side_effect=ProducerAuthenticationError()
    ):
        with pytest.raises(HTTPException) as error:
            ingest_event(event(), request(), authorization=None, db=db)
    assert error.value.status_code == 401


def test_event_ingestion_enforces_rate_limit_without_writes():
    db = object()
    principal = ProducerPrincipal("pc_test", "t1", "a1")
    with patch("src.api.routes.events.consume_limit", side_effect=RateLimitExceeded(19)), patch(
        "src.api.routes.events.authenticate_producer", return_value=principal
    ):
        with pytest.raises(HTTPException) as error:
            ingest_event(event(), request(), authorization="Bearer valid", db=db)
    assert error.value.status_code == 429
    assert error.value.headers["Retry-After"] == "19"
