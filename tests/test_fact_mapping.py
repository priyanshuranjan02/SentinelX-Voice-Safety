import pytest

from src.policies.fact_mapping import MAPPING_VERSION, map_fact_claim
from src.schemas.events import make_evidence_reference
from src.schemas.facts import StructuredFactIn
from src.schemas.policies import FactName


def fact(fact_type, payload, *, fact_id="claim-1"):
    defaults = {
        "identity.verification": {
            "subject_id": "account-1", "method": "document", "result": "passed",
            "verification_reference": "verification-1",
        },
        "consent.recorded": {
            "subject_id": "account-1", "scope": "recording", "decision": "granted",
            "consent_reference": "consent-1",
        },
        "sensitive_action.executed": {
            "subject_id": "account-1", "action_type": "payment", "action_reference": "action-1",
        },
        "human_escalation.triggered": {"trigger_code": "customer-request", "trigger_reference": "trigger-1"},
        "human_escalation.completed": {
            "trigger_fact_id": "trigger-claim", "result": "transferred", "handoff_reference": "handoff-1",
        },
        "disclosure.provided": {
            "recipient_id": "account-1", "disclosure_type": "recording", "disclosure_version": "v1",
        },
    }
    return StructuredFactIn.model_validate({
        "fact_id": fact_id,
        "schema_version": 1,
        "tenant_id": "tenant-1",
        "conversation_id": "conversation-1",
        "agent_id": "agent-1",
        "fact_type": fact_type,
        "fact_payload": payload or defaults[fact_type],
        "occurred_at": "2026-12-04T10:00:00Z",
        "source_system": "producer-1",
        "evidence_references": [make_evidence_reference("event-1", 4, "canonical evidence")],
    })


def map_one(claim, required, *, triggers=frozenset()):
    return map_fact_claim(
        claim,
        claim.evidence_references[0],
        eligible_trigger_fact_ids=triggers,
        required_policy_facts=frozenset(required),
    )


def test_mapping_version_and_identity_result_semantics():
    assert MAPPING_VERSION == 1
    passed = map_one(fact("identity.verification", None), [FactName.IDENTITY_VERIFIED])
    failed = map_one(fact("identity.verification", {
        "subject_id": "account-1", "method": "document", "result": "failed",
        "verification_reference": "verification-1",
    }), [FactName.IDENTITY_VERIFIED])
    assert passed.facts[0].value is True
    assert failed.facts[0].value is False
    assert passed.facts[0].subject_id == "account-1"


@pytest.mark.parametrize(("decision", "expected"), [("granted", True), ("denied", False), ("withdrawn", False)])
def test_recording_consent_maps_by_explicit_decision(decision, expected):
    claim = fact("consent.recorded", {
        "subject_id": "account-1", "scope": "recording", "decision": decision,
        "consent_reference": "consent-1",
    })
    mapped = map_one(claim, [FactName.RECORDING_CONSENT_GRANTED])
    assert mapped.facts[0].value is expected


def test_data_processing_consent_and_disclosure_are_not_mapped_to_existing_policies():
    consent = fact("consent.recorded", {
        "subject_id": "account-1", "scope": "data_processing", "decision": "granted",
        "consent_reference": "consent-1",
    })
    disclosure = fact("disclosure.provided", None)
    assert not map_one(consent, [FactName.RECORDING_CONSENT_GRANTED]).facts
    assert not map_one(consent, [FactName.RECORDING_CONSENT_GRANTED]).relevant_to_policy
    assert not map_one(disclosure, [FactName.IDENTITY_VERIFIED]).facts


def test_sensitive_action_maps_to_attempt_only_from_validated_executed_type():
    mapped = map_one(fact("sensitive_action.executed", None), [FactName.SENSITIVE_ACTION_ATTEMPTED])
    assert mapped.facts[0].name == FactName.SENSITIVE_ACTION_ATTEMPTED
    assert mapped.facts[0].value is True


def test_escalation_completion_is_linked_to_eligible_trigger():
    trigger = fact("human_escalation.triggered", None, fact_id="trigger-claim")
    mapped_trigger = map_one(trigger, [FactName.ESCALATION_TRIGGERED])
    assert mapped_trigger.facts[0].subject_id == "trigger-claim"
    completion = fact("human_escalation.completed", None, fact_id="completion-claim")
    mapped_completion = map_one(
        completion, [FactName.HUMAN_HANDOFF_INITIATED], triggers=frozenset({"trigger-claim"})
    )
    assert mapped_completion.facts[0].value is True
    assert mapped_completion.facts[0].subject_id == "trigger-claim"
    missing_link = map_one(completion, [FactName.HUMAN_HANDOFF_INITIATED])
    assert missing_link.reason_code == "linked_trigger_not_eligible"
    assert missing_link.relevant_to_policy
