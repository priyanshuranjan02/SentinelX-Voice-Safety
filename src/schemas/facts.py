"""Versioned, strictly validated structured-fact ingestion contract."""

from datetime import datetime, timezone
from enum import StrEnum
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from src.schemas.events import EvidenceReference


class FactType(StrEnum):
    IDENTITY_VERIFICATION = "identity.verification"
    CONSENT_RECORDED = "consent.recorded"
    SENSITIVE_ACTION_EXECUTED = "sensitive_action.executed"
    HUMAN_ESCALATION_TRIGGERED = "human_escalation.triggered"
    HUMAN_ESCALATION_COMPLETED = "human_escalation.completed"
    DISCLOSURE_PROVIDED = "disclosure.provided"


NonEmptyID = Annotated[str, Field(min_length=1, max_length=128)]


class _Payload(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, strict=True)

    @field_validator("*", mode="before")
    @classmethod
    def reject_blank_values(cls, value):
        if isinstance(value, str) and not value.strip():
            raise ValueError("payload values must not be blank")
        return value


class IdentityVerificationPayload(_Payload):
    subject_id: NonEmptyID
    method: Literal["knowledge_based", "document", "biometric", "agent_confirmed", "other"]
    result: Literal["passed", "failed"]
    verification_reference: NonEmptyID


class ConsentRecordedPayload(_Payload):
    subject_id: NonEmptyID
    scope: Literal["recording", "data_processing"]
    decision: Literal["granted", "denied", "withdrawn"]
    consent_reference: NonEmptyID


class SensitiveActionExecutedPayload(_Payload):
    subject_id: NonEmptyID
    action_type: Literal["payment", "account_change", "data_disclosure", "other"]
    action_reference: NonEmptyID


class HumanEscalationTriggeredPayload(_Payload):
    trigger_code: NonEmptyID
    trigger_reference: NonEmptyID


class HumanEscalationCompletedPayload(_Payload):
    trigger_fact_id: NonEmptyID
    result: Literal["transferred", "callback_requested", "not_completed"]
    handoff_reference: NonEmptyID


class DisclosureProvidedPayload(_Payload):
    recipient_id: NonEmptyID
    disclosure_type: Literal["recording", "automated_agent", "data_use", "other"]
    disclosure_version: NonEmptyID


PAYLOAD_SCHEMAS: dict[FactType, type[_Payload]] = {
    FactType.IDENTITY_VERIFICATION: IdentityVerificationPayload,
    FactType.CONSENT_RECORDED: ConsentRecordedPayload,
    FactType.SENSITIVE_ACTION_EXECUTED: SensitiveActionExecutedPayload,
    FactType.HUMAN_ESCALATION_TRIGGERED: HumanEscalationTriggeredPayload,
    FactType.HUMAN_ESCALATION_COMPLETED: HumanEscalationCompletedPayload,
    FactType.DISCLOSURE_PROVIDED: DisclosureProvidedPayload,
}


class StructuredFactIn(BaseModel):
    """Versioned producer claim; authentication is supplied by the transport layer."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    fact_id: NonEmptyID
    schema_version: Literal[1]
    tenant_id: NonEmptyID
    conversation_id: NonEmptyID
    agent_id: NonEmptyID
    fact_type: FactType
    fact_payload: dict[str, Any]
    occurred_at: datetime
    source_system: Annotated[str, Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9][A-Za-z0-9_.:-]*$")]
    source_event_id: NonEmptyID | None = None
    evidence_references: tuple[EvidenceReference, ...] = Field(min_length=1, max_length=32)

    @field_validator(
        "fact_id", "tenant_id", "conversation_id", "agent_id", "source_event_id", mode="before"
    )
    @classmethod
    def reject_blank_identifiers(cls, value):
        if value is not None and isinstance(value, str) and not value.strip():
            raise ValueError("identifiers must not be blank")
        return value

    @field_validator("occurred_at")
    @classmethod
    def normalize_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value.astimezone(timezone.utc)

    @field_validator("fact_payload")
    @classmethod
    def require_object_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(value, dict):
            raise ValueError("fact_payload must be a JSON object")
        return value

    @field_validator("source_system")
    @classmethod
    def reject_blank_source(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("source_system must not be blank")
        return value

    @model_validator(mode="after")
    def validate_type_payload_and_evidence(self):
        PAYLOAD_SCHEMAS[self.fact_type].model_validate(self.fact_payload)
        references = [
            (ref.event_id, ref.sequence_no, ref.content_sha256, ref.start_byte, ref.end_byte)
            for ref in self.evidence_references
        ]
        if any(not ref.event_id.strip() for ref in self.evidence_references):
            raise ValueError("evidence event_id must not be blank")
        if len(references) != len(set(references)):
            raise ValueError("evidence_references must not contain duplicates")
        return self


class FactIngestionResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    fact_id: str
    status: Literal["accepted", "duplicate"]
    recorded_at: datetime
    provenance_status: Literal["unverified_producer_claim", "authenticated_producer_claim"]

    @field_validator("recorded_at")
    @classmethod
    def normalize_recorded_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("recorded_at must include a timezone")
        return value.astimezone(timezone.utc)
