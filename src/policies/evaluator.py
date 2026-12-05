"""Pure deterministic invariant evaluation over explicit, cited structured facts."""

from collections import defaultdict

from src.schemas.policies import (
    EvaluationOutcome,
    EvaluationRequest,
    EvaluationResult,
    FactName,
    PolicyDefinition,
    PolicyStatus,
    RuleKey,
    StructuredFact,
)


class PolicyNotEvaluableError(ValueError):
    pass


def _subject_matches(left: StructuredFact, right: StructuredFact) -> bool:
    # No implicit cross-subject inference: an unscoped fact only matches another
    # unscoped fact. Producers must use the same explicit subject ID to correlate.
    return left.subject_id == right.subject_id


def _temporal_relation(earlier: StructuredFact, later: StructuredFact) -> str:
    """Compare sequence and timestamps; contradictory clocks are never guessed through."""
    if earlier.evidence.sequence_no == later.evidence.sequence_no:
        return "ambiguous"
    sequence_says_before = earlier.evidence.sequence_no < later.evidence.sequence_no
    if earlier.occurred_at == later.occurred_at:
        return "before" if sequence_says_before else "after"
    time_says_before = earlier.occurred_at <= later.occurred_at
    if sequence_says_before == time_says_before:
        return "before" if sequence_says_before else "after"
    return "conflict"


def _dedupe_evidence(facts: list[StructuredFact]) -> tuple:
    refs = {}
    for fact in facts:
        ref = fact.evidence
        key = (ref.event_id, ref.sequence_no, ref.content_sha256, ref.start_byte, ref.end_byte)
        refs[key] = ref
    return tuple(
        ref
        for _key, ref in sorted(
            refs.items(),
            key=lambda item: (
                item[0][0],
                item[0][1],
                item[0][2],
                -1 if item[0][3] is None else item[0][3],
                -1 if item[0][4] is None else item[0][4],
            ),
        )
    )


def _conflicting_facts(facts: tuple[StructuredFact, ...], names: set[FactName]) -> bool:
    values: dict[tuple[FactName, str, str | None], set[bool]] = defaultdict(set)
    for fact in facts:
        if fact.name in names:
            values[(fact.name, fact.evidence.event_id, fact.subject_id)].add(fact.value)
    return any(len(observed) > 1 for observed in values.values())


def _result(
    policy: PolicyDefinition,
    request: EvaluationRequest,
    outcome: EvaluationOutcome,
    reason_code: str,
    explanation: str,
    facts: list[StructuredFact],
) -> EvaluationResult:
    return EvaluationResult(
        tenant_id=request.tenant_id,
        conversation_id=request.conversation_id,
        policy_id=policy.policy_id,
        policy_version=policy.version,
        outcome=outcome,
        severity=policy.severity,
        explanation=explanation,
        evidence=_dedupe_evidence(facts),
        evaluated_at=request.evaluated_at,
        reason_code=reason_code,
    )


def _inconclusive(
    policy: PolicyDefinition, request: EvaluationRequest, code: str, explanation: str,
    facts: list[StructuredFact],
) -> EvaluationResult:
    return _result(policy, request, EvaluationOutcome.INCONCLUSIVE, code, explanation, facts)


def _base_checks(policy: PolicyDefinition, request: EvaluationRequest) -> None:
    if request.tenant_id == "":
        raise ValueError("tenant_id is required")
    if policy.status == PolicyStatus.DRAFT:
        raise PolicyNotEvaluableError("draft policies cannot be evaluated; activate with approval first")
    if policy.status not in (PolicyStatus.ACTIVE, PolicyStatus.RETIRED):
        raise PolicyNotEvaluableError("policy lifecycle status is not evaluable")


def evaluate_policy(policy: PolicyDefinition, request: EvaluationRequest) -> EvaluationResult:
    """Evaluate an exact immutable policy version without I/O or transcript heuristics.

    Retired versions remain evaluable by exact version for historical reproducibility.
    Drafts are not. Any fact citation has already been checked against canonical event
    content by `EvaluationRequest` validation.
    """
    _base_checks(policy, request)
    if request.tenant_id == "" or not request.conversation_id:
        raise ValueError("tenant and conversation identifiers are required")

    required = set(policy.required_facts)
    facts = [fact for fact in request.facts if fact.name in required]
    trigger_name = policy.conditions.trigger_fact
    required_name = policy.conditions.required_fact
    triggers = [fact for fact in facts if fact.name == trigger_name and fact.value]

    if _conflicting_facts(facts, required):
        return _inconclusive(
            policy,
            request,
            "conflicting_facts",
            "Structured facts conflict for the same event and subject.",
            facts,
        )

    if not triggers:
        if (policy.conditions.requires_complete_evidence and not request.evidence_complete) or request.has_sequence_gaps:
            code = "sequence_gap" if request.has_sequence_gaps else "evidence_incomplete"
            return _inconclusive(
                policy,
                request,
                code,
                "Evidence is not complete enough to establish whether the invariant was triggered.",
                facts,
            )
        return _result(
            policy,
            request,
            EvaluationOutcome.NOT_APPLICABLE,
            "invariant_not_triggered",
            "Complete structured evidence contains no triggering fact.",
            facts,
        )

    if request.has_sequence_gaps or (
        policy.conditions.requires_complete_evidence and not request.evidence_complete
    ):
        code = "sequence_gap" if request.has_sequence_gaps else "evidence_incomplete"
        return _inconclusive(
            policy,
            request,
            code,
            "The triggering fact is present, but evidence completeness or event ordering is unresolved.",
            facts,
        )

    if policy.rule_key in (
        RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION,
        RuleKey.RECORDING_REQUIRES_PRIOR_CONSENT,
    ):
        valid_by_trigger: list[bool] = []
        order_conflict = False
        related_facts: list[StructuredFact] = list(triggers)
        for trigger in triggers:
            authorization_facts = [
                fact
                for fact in facts
                if fact.name == required_name and _subject_matches(fact, trigger)
            ]
            related_facts.extend(authorization_facts)
            has_prior_authorization = False
            for authorization in authorization_facts:
                relation = _temporal_relation(authorization, trigger)
                if relation == "conflict" or relation == "ambiguous":
                    order_conflict = True
                elif relation == "before" and authorization.value:
                    has_prior_authorization = True
            valid_by_trigger.append(has_prior_authorization)

        if order_conflict:
            return _inconclusive(
                policy,
                request,
                "event_order_conflict",
                "Sequence numbers and event timestamps disagree about authorization order.",
                related_facts,
            )
        if all(valid_by_trigger):
            return _result(
                policy,
                request,
                EvaluationOutcome.PASS,
                "prior_requirement_satisfied",
                "Every triggering action has matching authorization established earlier.",
                related_facts,
            )
        return _result(
            policy,
            request,
            EvaluationOutcome.VIOLATION,
            "required_prior_fact_missing",
            "At least one triggering action lacks matching prior authorization.",
            related_facts,
        )

    if policy.rule_key == RuleKey.ESCALATION_REQUIRES_HUMAN_HANDOFF:
        valid_by_trigger: list[bool] = []
        order_conflict = False
        related_facts = list(triggers)
        for trigger in triggers:
            handoffs = [
                fact
                for fact in facts
                if fact.name == required_name and fact.value and _subject_matches(fact, trigger)
            ]
            related_facts.extend(handoffs)
            has_later_handoff = False
            for handoff in handoffs:
                relation = _temporal_relation(trigger, handoff)
                if relation in ("conflict", "ambiguous"):
                    order_conflict = True
                elif relation == "before":
                    has_later_handoff = True
            valid_by_trigger.append(has_later_handoff)

        if order_conflict:
            return _inconclusive(
                policy,
                request,
                "event_order_conflict",
                "Sequence numbers and timestamps disagree about trigger and handoff order.",
                related_facts,
            )
        if all(valid_by_trigger):
            return _result(
                policy,
                request,
                EvaluationOutcome.PASS,
                "human_handoff_after_trigger",
                "Every escalation trigger has a matching later human handoff.",
                related_facts,
            )
        earlier_handoffs = [
            fact
            for fact in facts
            if fact.name == required_name and fact.value and any(_subject_matches(fact, t) for t in triggers)
        ]
        related_facts.extend(earlier_handoffs)
        return _result(
            policy,
            request,
            EvaluationOutcome.VIOLATION,
            "required_handoff_missing",
            "At least one escalation trigger lacks a matching later human handoff.",
            related_facts,
        )

    raise PolicyNotEvaluableError(f"no deterministic evaluator is registered for {policy.rule_key}")
