import pytest
from pydantic import ValidationError

from src.schemas.events import VoiceEventIn


def test_rejects_unknown_speaker():
    with pytest.raises(ValidationError):
        VoiceEventIn(
            event_id="e1",
            tenant_id="t1",
            conversation_id="c1",
            agent_id="a1",
            sequence_no=1,
            speaker="moderator",
            text="hello",
            occurred_at="2026-12-03T12:00:00Z",
        )


def test_rejects_negative_sequence():
    with pytest.raises(ValidationError):
        VoiceEventIn(
            event_id="e1",
            tenant_id="t1",
            conversation_id="c1",
            agent_id="a1",
            sequence_no=-1,
            speaker="agent",
            text="hello",
            occurred_at="2026-12-03T12:00:00Z",
        )
