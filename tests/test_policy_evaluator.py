from datetime import datetime, timedelta, timezone
import hashlib

import pytest
from pydantic import ValidationError

from src.policies.evaluator import PolicyNotEvaluableError, evaluate_policy
from src.policies.templates import policy_templates
from src.schemas.events import make_evidence_reference
from src.schemas.policies import (
    EvaluationOutcome,
    EvaluationRequest,
    EvidenceEvent,
    FactName,
    PolicyDefinition,
    PolicyStatus,
    RuleKey,
    StructuredFact,
)

BASE = datetime(2026, 1, 1, tzinfo=timezone.utc)


def template_for(rule_key):
    return next(template for template in policy_templates() if template.rule_key == rule_key)


def policy_for(template, status=PolicyStatus.ACTIVE):
    data = template.model_dump()
    data.update(
        status=status,
        owner_id="owner-1",
        approved_by="approver-1",
        approved_at=BASE,
        approval_reference="approval-001",
        effective_at=BASE,
    )
    return PolicyDefinition.model_validate(data)


def evidence_event(sequence, second, event_id=None, *, conversation_id="c1", text="utterance"):
    return EvidenceEvent(
        event_id=event_id or f"e{sequence}",
        tenant_id="t1",
        conversation_id=conversation_id,
        sequence_no=sequence,
        occurred_at=BASE + timedelta(seconds=second),
        text=text,
    )


def fact(event, name, value=True, *, subject_id="account-1", start_byte=None, end_byte=None):
    evidence = make_evidence_reference(
        event.event_id,
        event.sequence_no,
        event.text,
        start_byte=start_byte,
        end_byte=end_byte,
    )
    return StructuredFact(
        name=name,
        value=value,
        evidence=evidence,
        occurred_at=event.occurred_at,
        subject_id=subject_id,
    )


def request(events=(), facts=(), *, complete=False, has_gaps=False, tenant_id="t1", conversation_id="c1"):
    return EvaluationRequest(
        tenant_id=tenant_id,
        conversation_id=conversation_id,
        events=tuple(events),
        facts=tuple(facts),
        evidence_complete=complete,
        has_sequence_gaps=has_gaps,
        evaluated_at=BASE + timedelta(days=1),
    )


def facts_for_pass(template):
    trigger_name, required_name = template.required_facts
    if template.rule_key == RuleKey.ESCALATION_REQUIRES_HUMAN_HANDOFF:
        trigger_event = evidence_event(1, 1)
        required_event = evidence_event(2, 2)
    else:
        required_event = evidence_event(1, 1)
        trigger_event = evidence_event(2, 2)
    return (
        [required_event, trigger_event],
        [fact(trigger_event, trigger_name), fact(required_event, required_name)],
    )


@pytest.mark.parametrize("template", policy_templates(), ids=lambda item: item.policy_id)
def test_each_template_supports_all_four_outcomes(template):
    policy = policy_for(template)
    events, facts = facts_for_pass(template)
    assert evaluate_policy(policy, request(events, facts, complete=True)).outcome == EvaluationOutcome.PASS

    trigger_name = template.required_facts[0]
    trigger = evidence_event(1, 1)
    result = evaluate_policy(policy, request([trigger], [fact(trigger, trigger_name)], complete=True))
    assert result.outcome == EvaluationOutcome.VIOLATION

    result = evaluate_policy(policy, request([trigger], [fact(trigger, trigger_name)], complete=False))
    assert result.outcome == EvaluationOutcome.INCONCLUSIVE

    result = evaluate_policy(policy, request(complete=True))
    assert result.outcome == EvaluationOutcome.NOT_APPLICABLE


def test_consent_or_verification_after_protected_action_is_not_prior_authorization():
    template = template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION)
    policy = policy_for(template)
    action = evidence_event(1, 1)
    verification = evidence_event(2, 2)
    result = evaluate_policy(
        policy,
        request(
            [action, verification],
            [
                fact(action, FactName.SENSITIVE_ACTION_ATTEMPTED),
                fact(verification, FactName.IDENTITY_VERIFIED),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.VIOLATION
    assert result.reason_code == "required_prior_fact_missing"


def test_recording_consent_after_start_is_a_violation():
    policy = policy_for(template_for(RuleKey.RECORDING_REQUIRES_PRIOR_CONSENT))
    start = evidence_event(1, 1)
    consent = evidence_event(2, 2)
    result = evaluate_policy(
        policy,
        request(
            [start, consent],
            [
                fact(start, FactName.RECORDING_STARTED),
                fact(consent, FactName.RECORDING_CONSENT_GRANTED),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.VIOLATION


def test_multiple_triggers_violate_when_one_lacks_prior_authorization():
    policy = policy_for(template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION))
    verification = evidence_event(1, 1, "verified")
    action_one = evidence_event(2, 2, "action-1")
    action_two = evidence_event(3, 3, "action-2")
    result = evaluate_policy(
        policy,
        request(
            [verification, action_one, action_two],
            [
                fact(verification, FactName.IDENTITY_VERIFIED),
                fact(action_one, FactName.SENSITIVE_ACTION_ATTEMPTED),
                fact(action_two, FactName.SENSITIVE_ACTION_ATTEMPTED, subject_id="account-2"),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.VIOLATION


def test_authorization_for_a_different_subject_does_not_satisfy_action():
    policy = policy_for(template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION))
    verification = evidence_event(1, 1, "verified")
    action = evidence_event(2, 2, "action")
    result = evaluate_policy(
        policy,
        request(
            [verification, action],
            [
                fact(verification, FactName.IDENTITY_VERIFIED, subject_id="account-1"),
                fact(action, FactName.SENSITIVE_ACTION_ATTEMPTED, subject_id="account-2"),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.VIOLATION


def test_handoff_before_escalation_trigger_does_not_satisfy_requirement():
    policy = policy_for(template_for(RuleKey.ESCALATION_REQUIRES_HUMAN_HANDOFF))
    handoff = evidence_event(1, 1)
    trigger = evidence_event(2, 2)
    result = evaluate_policy(
        policy,
        request(
            [handoff, trigger],
            [
                fact(handoff, FactName.HUMAN_HANDOFF_INITIATED),
                fact(trigger, FactName.ESCALATION_TRIGGERED),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.VIOLATION
    assert result.reason_code == "required_handoff_missing"


def test_sequence_gap_makes_order_sensitive_evaluation_inconclusive():
    policy = policy_for(template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION))
    verified = evidence_event(1, 1)
    action = evidence_event(3, 3)
    result = evaluate_policy(
        policy,
        request(
            [verified, action],
            [
                fact(verified, FactName.IDENTITY_VERIFIED),
                fact(action, FactName.SENSITIVE_ACTION_ATTEMPTED),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.INCONCLUSIVE
    assert result.reason_code == "sequence_gap"


def test_conflicting_fact_values_for_same_event_are_inconclusive():
    policy = policy_for(template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION))
    verified = evidence_event(1, 1)
    action = evidence_event(2, 2)
    result = evaluate_policy(
        policy,
        request(
            [verified, action],
            [
                fact(verified, FactName.IDENTITY_VERIFIED, True),
                fact(verified, FactName.IDENTITY_VERIFIED, False),
                fact(action, FactName.SENSITIVE_ACTION_ATTEMPTED),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.INCONCLUSIVE
    assert result.reason_code == "conflicting_facts"


def test_sequence_and_timestamp_disagreement_is_inconclusive():
    policy = policy_for(template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION))
    verified = evidence_event(1, 3)
    action = evidence_event(2, 2)
    result = evaluate_policy(
        policy,
        request(
            [verified, action],
            [
                fact(verified, FactName.IDENTITY_VERIFIED),
                fact(action, FactName.SENSITIVE_ACTION_ATTEMPTED),
            ],
            complete=True,
        ),
    )
    assert result.outcome == EvaluationOutcome.INCONCLUSIVE
    assert result.reason_code == "event_order_conflict"


def test_evidence_scope_hash_offsets_and_sequence_are_validated():
    event = evidence_event(1, 1, text="é")
    from src.schemas.events import EvidenceReference

    ref = EvidenceReference(
        event_id=event.event_id,
        sequence_no=1,
        content_sha256=hashlib.sha256(event.text.encode("utf-8")).hexdigest(),
        start_byte=1,
        end_byte=2,
    )
    malformed = StructuredFact(
        name=FactName.SENSITIVE_ACTION_ATTEMPTED,
        value=True,
        evidence=ref,
        occurred_at=event.occurred_at,
    )
    with pytest.raises(ValidationError, match="UTF-8 boundaries"):
        request([event], [malformed])

    cross_conversation = evidence_event(1, 1, conversation_id="other")
    with pytest.raises(ValidationError, match="evaluated tenant and conversation"):
        request([cross_conversation], [])

    wrong_hash = make_evidence_reference(event.event_id, 1, "different")
    bad_fact = StructuredFact(
        name=FactName.SENSITIVE_ACTION_ATTEMPTED,
        value=True,
        evidence=wrong_hash,
        occurred_at=event.occurred_at,
    )
    with pytest.raises(ValidationError, match="content hash"):
        request([event], [bad_fact])


def test_draft_templates_are_unapproved_and_not_evaluable():
    for template in policy_templates():
        assert template.status == PolicyStatus.DRAFT
        assert template.approved_by is None
        with pytest.raises(PolicyNotEvaluableError, match="draft"):
            evaluate_policy(template, request(complete=True))


def test_transcript_wording_alone_never_creates_structured_facts():
    policy = policy_for(template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION))
    transcript = evidence_event(1, 1, text="I verified your identity before doing that.")
    result = evaluate_policy(policy, request([transcript], [], complete=True))
    assert result.outcome == EvaluationOutcome.NOT_APPLICABLE
    assert result.evidence == ()


def test_results_are_repeatable_and_retired_versions_remain_evaluable():
    template = template_for(RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION)
    policy = policy_for(template, status=PolicyStatus.RETIRED)
    events, facts = facts_for_pass(template)
    evaluation = request(events, facts, complete=True)
    first = evaluate_policy(policy, evaluation)
    second = evaluate_policy(policy, evaluation)
    assert first == second
    assert first.policy_id == policy.policy_id
    assert first.policy_version == policy.version
    assert first.evaluated_at == evaluation.evaluated_at
