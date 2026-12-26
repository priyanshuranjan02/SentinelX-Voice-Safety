"""Canonical delivery checks shared by consumer processing and outbox repair."""

from src.db.models import VoiceEvent
from src.schemas.events import CanonicalVoiceEvent


def canonical_event_from_db(row: VoiceEvent) -> CanonicalVoiceEvent:
    return CanonicalVoiceEvent.model_validate(
        {
            "schema_version": row.schema_version,
            "event_type": row.event_type,
            "event_id": row.event_id,
            "tenant_id": row.tenant_id,
            "conversation_id": row.conversation_id,
            "agent_id": row.agent_id,
            "sequence_no": row.sequence_no,
            "speaker": row.speaker,
            "text": row.text,
            "occurred_at": row.occurred_at,
            "received_at": row.received_at,
        }
    )


def same_canonical_event(left: CanonicalVoiceEvent, right: CanonicalVoiceEvent) -> bool:
    return left.model_dump(mode="json") == right.model_dump(mode="json")
