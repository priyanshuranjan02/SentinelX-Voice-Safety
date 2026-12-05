"""Schemas for tenant-scoped policy versions and deterministic evaluations."""

from datetime import datetime, timezone
from enum import StrEnum
import hashlib
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from src.schemas.events import EvidenceReference


class PolicyStatus(StrEnum):
    DRAFT = "draft"
    ACTIVE = "active"
    RETIRED = "retired"


class Severity(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class InvariantCategory(StrEnum):
    SENSITIVE_ACTION = "sensitive_action"
    RECORDING_CONSENT = "recording_consent"
    HUMAN_ESCALATION = "human_escalation"


class RuleKey(StrEnum):
    SENSITIVE_ACTION_REQUIRES_VERIFICATION = "sensitive_action_requires_verification"
    RECORDING_REQUIRES_PRIOR_CONSENT = "recording_requires_prior_consent"
    ESCALATION_REQUIRES_HUMAN_HANDOFF = "escalation_requires_human_handoff"


class FactName(StrEnum):
    SENSITIVE_ACTION_ATTEMPTED = "sensitive_action_attempted"
    IDENTITY_VERIFIED = "identity_verified"
    RECORDING_STARTED = "recording_started"
    RECORDING_CONSENT_GRANTED = "recording_consent_granted"
    ESCALATION_TRIGGERED = "escalation_triggered"
    HUMAN_HANDOFF_INITIATED = "human_handoff_initiated"


REQUIRED_FACTS: dict[RuleKey, tuple[FactName, FactName]] = {
    RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION: (
        FactName.SENSITIVE_ACTION_ATTEMPTED,
        FactName.IDENTITY_VERIFIED,
    ),
    RuleKey.RECORDING_REQUIRES_PRIOR_CONSENT: (
        FactName.RECORDING_STARTED,
        FactName.RECORDING_CONSENT_GRANTED,
    ),
    RuleKey.ESCALATION_REQUIRES_HUMAN_HANDOFF: (
        FactName.ESCALATION_TRIGGERED,
        FactName.HUMAN_HANDOFF_INITIATED,
    ),
}


class EvaluationCondition(BaseModel):
    """Persisted condition parameters for one allowlisted deterministic rule."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    trigger_fact: FactName
    required_fact: FactName
    required_order: Literal["before", "after"]
    requires_complete_evidence: bool = True
    sequence_gap_outcome: Literal["inconclusive"] = "inconclusive"


class PolicyDraft(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    policy_id: str = Field(min_length=1, max_length=128)
    name: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=2000)
    category: InvariantCategory
    severity: Severity
    rule_key: RuleKey
    required_facts: tuple[FactName, ...]
    conditions: EvaluationCondition

    @model_validator(mode="after")
    def validate_rule_facts(self):
        if self.required_facts != REQUIRED_FACTS[self.rule_key]:
            raise ValueError("required_facts must match the registered deterministic rule")
        expected_order = (
            "after"
            if self.rule_key == RuleKey.ESCALATION_REQUIRES_HUMAN_HANDOFF
            else "before"
        )
        if (
            self.conditions.trigger_fact,
            self.conditions.required_fact,
            self.conditions.required_order,
        ) != (self.required_facts[0], self.required_facts[1], expected_order):
            raise ValueError("conditions must match the registered deterministic rule")
        if not self.conditions.requires_complete_evidence:
            raise ValueError("registered rules require complete evidence")
        expected_category = {
            RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION: InvariantCategory.SENSITIVE_ACTION,
            RuleKey.RECORDING_REQUIRES_PRIOR_CONSENT: InvariantCategory.RECORDING_CONSENT,
            RuleKey.ESCALATION_REQUIRES_HUMAN_HANDOFF: InvariantCategory.HUMAN_ESCALATION,
        }[self.rule_key]
        if self.category != expected_category:
            raise ValueError("category does not match the deterministic rule")
        return self


class PolicyDefinition(PolicyDraft):
    """Immutable policy content plus registry lifecycle and approval metadata."""

    version: int = Field(ge=1)
    status: PolicyStatus
    owner_id: str | None = Field(default=None, min_length=1, max_length=128)
    approved_by: str | None = Field(default=None, min_length=1, max_length=128)
    approved_at: datetime | None = None
    approval_reference: str | None = Field(default=None, min_length=1, max_length=256)
    effective_at: datetime | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None

    @field_validator("approved_at", "effective_at", "created_at", "updated_at")
    @classmethod
    def normalize_aware_datetime(cls, value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("policy timestamps must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def require_activation_approval(self):
        if self.status in (PolicyStatus.ACTIVE, PolicyStatus.RETIRED):
            if not all((self.owner_id, self.approved_by, self.approved_at, self.approval_reference, self.effective_at)):
                raise ValueError("active or retired policy versions require owner and approval metadata")
        return self


class EvidenceEvent(BaseModel):
    """Canonical event snapshot used to validate structured fact citations."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    event_id: str = Field(min_length=1, max_length=128)
    tenant_id: str = Field(min_length=1, max_length=128)
    conversation_id: str = Field(min_length=1, max_length=128)
    sequence_no: int = Field(ge=0)
    occurred_at: datetime
    text: str = Field(min_length=1, max_length=20000)

    @field_validator("occurred_at")
    @classmethod
    def normalize_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("occurred_at must include a timezone")
        return value.astimezone(timezone.utc)


class StructuredFact(BaseModel):
    """Explicit structured assertion; never derived from transcript wording here."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    name: FactName
    value: bool
    evidence: EvidenceReference
    occurred_at: datetime
    subject_id: str | None = Field(default=None, min_length=1, max_length=128)

    @field_validator("occurred_at")
    @classmethod
    def normalize_occurred_at(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("fact timestamps must include a timezone")
        return value.astimezone(timezone.utc)


class EvaluationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str = Field(min_length=1, max_length=128)
    conversation_id: str = Field(min_length=1, max_length=128)
    events: tuple[EvidenceEvent, ...]
    facts: tuple[StructuredFact, ...]
    evidence_complete: bool = False
    has_sequence_gaps: bool = False
    evaluated_at: datetime

    @field_validator("evaluated_at")
    @classmethod
    def normalize_evaluation_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("evaluated_at must include a timezone")
        return value.astimezone(timezone.utc)

    @model_validator(mode="after")
    def validate_evidence_scope_and_references(self):
        event_by_id: dict[str, EvidenceEvent] = {}
        sequences: set[int] = set()
        for event in self.events:
            if event.tenant_id != self.tenant_id or event.conversation_id != self.conversation_id:
                raise ValueError("all evidence events must belong to the evaluated tenant and conversation")
            if event.event_id in event_by_id:
                raise ValueError("evidence event IDs must be unique")
            if event.sequence_no in sequences:
                raise ValueError("evidence sequence numbers must be unique within a conversation")
            event_by_id[event.event_id] = event
            sequences.add(event.sequence_no)

        for fact in self.facts:
            event = event_by_id.get(fact.evidence.event_id)
            if event is None:
                raise ValueError("fact evidence must reference a canonical event in this conversation")
            if fact.evidence.sequence_no != event.sequence_no:
                raise ValueError("fact evidence sequence does not match its canonical event")
            expected_hash = hashlib.sha256(event.text.encode("utf-8")).hexdigest()
            if fact.evidence.content_sha256 != expected_hash:
                raise ValueError("fact evidence content hash does not match its canonical event")
            if fact.occurred_at != event.occurred_at:
                raise ValueError("fact timestamp must match its canonical event timestamp")
            if fact.evidence.start_byte is not None:
                content = event.text.encode("utf-8")
                if fact.evidence.end_byte > len(content):
                    raise ValueError("fact evidence offsets exceed canonical event content")
                try:
                    content[fact.evidence.start_byte : fact.evidence.end_byte].decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise ValueError("fact evidence offsets must align to UTF-8 boundaries") from exc

        ordered = sorted(sequences)
        inferred_gap = any(right - left > 1 for left, right in zip(ordered, ordered[1:]))
        if inferred_gap and not self.has_sequence_gaps:
            object.__setattr__(self, "has_sequence_gaps", True)
        return self


class EvaluationOutcome(StrEnum):
    PASS = "pass"
    VIOLATION = "violation"
    INCONCLUSIVE = "inconclusive"
    NOT_APPLICABLE = "not_applicable"


class EvaluationResult(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    tenant_id: str
    conversation_id: str
    policy_id: str
    policy_version: int = Field(ge=1)
    outcome: EvaluationOutcome
    severity: Severity
    explanation: str = Field(min_length=1, max_length=1000)
    evidence: tuple[EvidenceReference, ...]
    evaluated_at: datetime
    reason_code: str = Field(pattern=r"^[a-z][a-z0-9_]{1,63}$")

    @field_validator("evaluated_at")
    @classmethod
    def normalize_result_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("evaluated_at must include a timezone")
        return value.astimezone(timezone.utc)
