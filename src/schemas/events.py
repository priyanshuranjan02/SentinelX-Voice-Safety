from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


class VoiceEventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    conversation_id: str = Field(min_length=1, max_length=128)
    agent_id: str = Field(min_length=1, max_length=128)
    sequence_no: int = Field(ge=0)
    speaker: Literal["agent", "customer", "system"]
    text: str = Field(min_length=1, max_length=20000)
    occurred_at: datetime


class EventAccepted(BaseModel):
    event_id: str
    status: Literal["accepted", "duplicate"]
    queued: bool
