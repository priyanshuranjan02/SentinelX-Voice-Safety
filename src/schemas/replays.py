"""Audit schema for controlled conversation-policy replay results."""

from datetime import datetime, timezone
from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from src.schemas.policies import EvaluationResult, FactName


class ReplayCompleteness(StrEnum):
    COMPLETE_RELATIVE_TO_BOUNDARY = "complete_relative_to_boundary"
    NO_FACTS = "no_facts"
    INCOMPLETE_EVIDENCE = "incomplete_evidence"
    SEQUENCE_GAP = "sequence_gap"
    MAPPING_INCOMPLETE = "mapping_incomplete"
    UNKNOWN = "unknown"


class ReplayFactDisposition(StrEnum):
    ELIGIBLE = "eligible"
    EXCLUDED = "excluded"
    REJECTED = "rejected"


class ReplayFactAudit(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    fact_id: str = Field(min_length=1, max_length=128)
    eligibility: ReplayFactDisposition
    reason_code: str | None = Field(default=None, max_length=64)
    mapped_fact_names: tuple[FactName, ...] = ()


class ConversationReplayResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    replay_id: str = Field(pattern=r"^[a-f0-9]{64}$")
    status: Literal["accepted", "duplicate"]
    tenant_id: str
    conversation_id: str
    policy_id: str
    policy_version: int = Field(ge=1)
    mapping_version: int = Field(ge=1)
    boundary_sequence_no: int = Field(ge=0)
    boundary_event_id: str
    input_facts_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    evidence_fingerprint: str = Field(pattern=r"^[a-f0-9]{64}$")
    completeness_status: ReplayCompleteness
    facts_considered: int = Field(ge=0)
    facts_eligible: int = Field(ge=0)
    facts_excluded: int = Field(ge=0)
    facts_rejected: int = Field(ge=0)
    mapping_audit: tuple[ReplayFactAudit, ...]
    evaluation: EvaluationResult
    trust_note: str
    completeness_note: str
    created_at: datetime

    @field_validator("created_at")
    @classmethod
    def normalize_created_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("created_at must include a timezone")
        return value.astimezone(timezone.utc)
