"""Explicit, versioned mapping from authenticated fact claims to evaluator inputs."""

from dataclasses import dataclass

from src.schemas.events import EvidenceReference
from src.schemas.facts import FactType, StructuredFactIn
from src.schemas.policies import FactName, StructuredFact

MAPPING_VERSION = 1


@dataclass(frozen=True)
class FactMappingRule:
    fact_type: FactType
    evaluator_facts: tuple[FactName, ...]
    required_payload_fields: tuple[str, ...]
    required_evidence: bool
    semantics: str


FACT_MAPPING_REGISTRY: dict[FactType, FactMappingRule] = {
    FactType.IDENTITY_VERIFICATION: FactMappingRule(
        fact_type=FactType.IDENTITY_VERIFICATION,
        evaluator_facts=(FactName.IDENTITY_VERIFIED,),
        required_payload_fields=("subject_id", "method", "result", "verification_reference"),
        required_evidence=True,
        semantics="result=passed maps true; result=failed maps false, scoped by subject_id",
    ),
    FactType.CONSENT_RECORDED: FactMappingRule(
        fact_type=FactType.CONSENT_RECORDED,
        evaluator_facts=(FactName.RECORDING_CONSENT_GRANTED,),
        required_payload_fields=("subject_id", "scope", "decision", "consent_reference"),
        required_evidence=True,
        semantics=("only scope=recording maps; granted maps true and denied/withdrawn map false; "
                   "data_processing consent is not used by current policies"),
    ),
    FactType.SENSITIVE_ACTION_EXECUTED: FactMappingRule(
        fact_type=FactType.SENSITIVE_ACTION_EXECUTED,
        evaluator_facts=(FactName.SENSITIVE_ACTION_ATTEMPTED,),
        required_payload_fields=("subject_id", "action_type", "action_reference"),
        required_evidence=True,
        semantics="an executed sensitive action supports an attempted-action trigger, scoped by subject_id",
    ),
    FactType.HUMAN_ESCALATION_TRIGGERED: FactMappingRule(
        fact_type=FactType.HUMAN_ESCALATION_TRIGGERED,
        evaluator_facts=(FactName.ESCALATION_TRIGGERED,),
        required_payload_fields=("trigger_code", "trigger_reference"),
        required_evidence=True,
        semantics="maps true and uses the source fact ID as an evaluator correlation subject",
    ),
    FactType.HUMAN_ESCALATION_COMPLETED: FactMappingRule(
        fact_type=FactType.HUMAN_ESCALATION_COMPLETED,
        evaluator_facts=(FactName.HUMAN_HANDOFF_INITIATED,),
        required_payload_fields=("trigger_fact_id", "result", "handoff_reference"),
        required_evidence=True,
        semantics=("maps true only for result=transferred; callback_requested and not_completed map false; "
                   "must reference an eligible human_escalation.triggered fact"),
    ),
    FactType.DISCLOSURE_PROVIDED: FactMappingRule(
        fact_type=FactType.DISCLOSURE_PROVIDED,
        evaluator_facts=(),
        required_payload_fields=("recipient_id", "disclosure_type", "disclosure_version"),
        required_evidence=True,
        semantics="retained as an authenticated claim but not mapped by any current policy rule",
    ),
}


@dataclass(frozen=True)
class MappingOutcome:
    facts: tuple[StructuredFact, ...]
    reason_code: str | None = None
    relevant_to_policy: bool = True


def potential_fact_names(fact_type: str, payload: object) -> frozenset[FactName]:
    """Conservatively identify evaluator facts a malformed claim could have supported."""
    try:
        parsed_type = FactType(fact_type)
    except ValueError:
        return frozenset()
    rule = FACT_MAPPING_REGISTRY[parsed_type]
    if parsed_type == FactType.CONSENT_RECORDED:
        return frozenset(rule.evaluator_facts if isinstance(payload, dict) and payload.get("scope") == "recording" else ())
    return frozenset(rule.evaluator_facts)


def map_fact_claim(
    fact: StructuredFactIn,
    evidence: EvidenceReference,
    *,
    eligible_trigger_fact_ids: frozenset[str],
    required_policy_facts: frozenset[FactName],
) -> MappingOutcome:
    """Map one validated producer claim without consulting transcript wording."""
    rule = FACT_MAPPING_REGISTRY[fact.fact_type]
    if not required_policy_facts.intersection(rule.evaluator_facts):
        return MappingOutcome((), "not_used_by_policy", relevant_to_policy=False)

    payload = fact.fact_payload
    subject_id: str | None = None
    if fact.fact_type == FactType.IDENTITY_VERIFICATION:
        mapped_name = FactName.IDENTITY_VERIFIED
        value = payload["result"] == "passed"
        subject_id = payload["subject_id"]
    elif fact.fact_type == FactType.CONSENT_RECORDED:
        if payload["scope"] != "recording":
            return MappingOutcome((), "scope_not_supported", relevant_to_policy=False)
        mapped_name = FactName.RECORDING_CONSENT_GRANTED
        value = payload["decision"] == "granted"
        subject_id = payload["subject_id"]
    elif fact.fact_type == FactType.SENSITIVE_ACTION_EXECUTED:
        mapped_name = FactName.SENSITIVE_ACTION_ATTEMPTED
        value = True
        subject_id = payload["subject_id"]
    elif fact.fact_type == FactType.HUMAN_ESCALATION_TRIGGERED:
        mapped_name = FactName.ESCALATION_TRIGGERED
        value = True
        # This lets the existing evaluator correlate a completion only with its trigger.
        subject_id = fact.fact_id
    elif fact.fact_type == FactType.HUMAN_ESCALATION_COMPLETED:
        mapped_name = FactName.HUMAN_HANDOFF_INITIATED
        trigger_fact_id = payload["trigger_fact_id"]
        if trigger_fact_id not in eligible_trigger_fact_ids:
            return MappingOutcome((), "linked_trigger_not_eligible")
        value = payload["result"] == "transferred"
        subject_id = trigger_fact_id
    else:
        return MappingOutcome((), "no_policy_mapping", relevant_to_policy=False)

    if mapped_name not in required_policy_facts:
        return MappingOutcome((), "not_used_by_policy", relevant_to_policy=False)
    return MappingOutcome((StructuredFact(
        name=mapped_name,
        value=value,
        evidence=evidence,
        occurred_at=fact.occurred_at,
        subject_id=subject_id,
    ),))
