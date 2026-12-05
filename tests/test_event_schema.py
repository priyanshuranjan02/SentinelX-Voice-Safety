import hashlib

import pytest
from pydantic import ValidationError

from src.schemas.events import (
    CanonicalVoiceEvent,
    EvidenceReference,
    VoiceEventIn,
    make_evidence_reference,
)


def event_data(**overrides):
    data = {
        "event_id": "e1", "tenant_id": "t1", "conversation_id": "c1", "agent_id": "a1",
        "sequence_no": 1, "speaker": "agent", "text": "hello", "occurred_at": "2026-12-03T12:00:00Z",
    }
    data.update(overrides)
    return data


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


def test_existing_transcript_payload_defaults_to_version_one_segment():
    event = VoiceEventIn.model_validate(event_data())
    assert event.schema_version == 1
    assert event.event_type == "transcript.segment"
    assert event.model_dump(mode="json")["occurred_at"] == "2026-12-03T12:00:00Z"


def test_canonical_event_serializes_received_at_in_utc():
    event = CanonicalVoiceEvent.model_validate(
        {**event_data(), "received_at": "2026-12-03T13:00:00+01:00"}
    )
    assert event.model_dump(mode="json")["received_at"] == "2026-12-03T12:00:00Z"


@pytest.mark.parametrize("version", [0, 2, "1"])
def test_rejects_unsupported_or_noncanonical_schema_version(version):
    with pytest.raises(ValidationError):
        VoiceEventIn.model_validate(event_data(schema_version=version))


def test_rejects_unsupported_event_type_and_client_received_at():
    with pytest.raises(ValidationError):
        VoiceEventIn.model_validate(event_data(event_type="conversation.completed"))
    with pytest.raises(ValidationError):
        VoiceEventIn.model_validate(event_data(received_at="2026-12-03T12:00:00Z"))


def test_rejects_missing_and_naive_occurred_at():
    missing = event_data()
    del missing["occurred_at"]
    with pytest.raises(ValidationError):
        VoiceEventIn.model_validate(missing)
    with pytest.raises(ValidationError):
        VoiceEventIn.model_validate(event_data(occurred_at="2026-12-03T12:00:00"))


def test_evidence_reference_validates_hash_offsets_and_utf8_boundaries():
    reference = make_evidence_reference("e1", 1, "aéz", start_byte=1, end_byte=3)
    assert reference.content_sha256 == hashlib.sha256("aéz".encode("utf-8")).hexdigest()
    assert reference.start_byte == 1 and reference.end_byte == 3
    with pytest.raises(ValueError, match="character boundaries"):
        make_evidence_reference("e1", 1, "aéz", start_byte=2, end_byte=3)
    with pytest.raises(ValueError, match="outside"):
        make_evidence_reference("e1", 1, "aéz", start_byte=0, end_byte=5)
    with pytest.raises(ValidationError):
        EvidenceReference(event_id="e1", sequence_no=1, content_sha256="bad", start_byte=1)
