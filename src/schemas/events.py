from datetime import datetime, timezone
import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class VoiceEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1] = 1
    event_type: Literal["transcript.segment"] = "transcript.segment"
    event_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    conversation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    sequence_no: int = Field(ge=0)
    speaker: Literal["agent", "customer", "system"]
    text: str = Field(min_length=1, max_length=20000)
    occurred_at: datetime

    @field_validator("occurred_at")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value.astimezone(timezone.utc)


class CanonicalVoiceEvent(VoiceEventIn):
    """Versioned event envelope persisted and published by SentinelX."""

    received_at: datetime

    @field_validator("received_at")
    @classmethod
    def normalize_received_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("received_at must include a timezone")
        return value.astimezone(timezone.utc)


class EvidenceReference(BaseModel):
    """Stable pointer to event content; offsets are UTF-8 byte offsets, end-exclusive."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(min_length=1, max_length=128)
    sequence_no: int = Field(ge=0)
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    start_byte: int | None = Field(default=None, ge=0)
    end_byte: int | None = Field(default=None, ge=0)

    @model_validator(mode="after")
    def validate_offset_pair(self):
        if (self.start_byte is None) != (self.end_byte is None):
            raise ValueError("start_byte and end_byte must be supplied together")
        if self.start_byte is not None and self.end_byte <= self.start_byte:
            raise ValueError("evidence byte offsets must form a non-empty range")
        return self


def make_evidence_reference(
    event_id: str,
    sequence_no: int,
    text: str,
    *,
    start_byte: int | None = None,
    end_byte: int | None = None,
) -> EvidenceReference:
    """Build an evidence pointer and ensure optional offsets address valid UTF-8 boundaries."""
    content = text.encode("utf-8")
    if start_byte is not None or end_byte is not None:
        if start_byte is None or end_byte is None or start_byte < 0 or end_byte > len(content):
            raise ValueError("evidence offsets are outside the UTF-8 content")
        try:
            content[start_byte:end_byte].decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("evidence offsets must align to UTF-8 character boundaries") from exc
    return EvidenceReference(
        event_id=event_id,
        sequence_no=sequence_no,
        content_sha256=hashlib.sha256(content).hexdigest(),
        start_byte=start_byte,
        end_byte=end_byte,
    )


class EventAccepted(BaseModel):
    event_id: str
    status: Literal["accepted", "duplicate"]
    queued: bool
