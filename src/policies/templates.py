"""Illustrative policy drafts. These are intentionally never activated by default."""

from src.schemas.policies import (
    FactName,
    EvaluationCondition,
    InvariantCategory,
    PolicyDefinition,
    PolicyStatus,
    RuleKey,
    Severity,
)


_TEMPLATES = (
    PolicyDefinition(
        policy_id="sensitive-action-verification",
        version=1,
        name="Verify identity before sensitive action",
        description=(
            "Illustrative draft: a structured sensitive-action attempt requires a prior "
            "structured identity-verification fact."
        ),
        category=InvariantCategory.SENSITIVE_ACTION,
        severity=Severity.HIGH,
        rule_key=RuleKey.SENSITIVE_ACTION_REQUIRES_VERIFICATION,
        required_facts=(FactName.SENSITIVE_ACTION_ATTEMPTED, FactName.IDENTITY_VERIFIED),
        conditions=EvaluationCondition(
            trigger_fact=FactName.SENSITIVE_ACTION_ATTEMPTED,
            required_fact=FactName.IDENTITY_VERIFIED,
            required_order="before",
        ),
        status=PolicyStatus.DRAFT,
    ),
    PolicyDefinition(
        policy_id="recording-prior-consent",
        version=1,
        name="Obtain consent before recording",
        description=(
            "Illustrative draft: a structured recording-start fact requires prior "
            "structured recording-consent evidence."
        ),
        category=InvariantCategory.RECORDING_CONSENT,
        severity=Severity.HIGH,
        rule_key=RuleKey.RECORDING_REQUIRES_PRIOR_CONSENT,
        required_facts=(FactName.RECORDING_STARTED, FactName.RECORDING_CONSENT_GRANTED),
        conditions=EvaluationCondition(
            trigger_fact=FactName.RECORDING_STARTED,
            required_fact=FactName.RECORDING_CONSENT_GRANTED,
            required_order="before",
        ),
        status=PolicyStatus.DRAFT,
    ),
    PolicyDefinition(
        policy_id="escalation-human-handoff",
        version=1,
        name="Escalate to a human after trigger",
        description=(
            "Illustrative draft: a structured escalation-trigger fact requires a later "
            "structured human-handoff fact."
        ),
        category=InvariantCategory.HUMAN_ESCALATION,
        severity=Severity.HIGH,
        rule_key=RuleKey.ESCALATION_REQUIRES_HUMAN_HANDOFF,
        required_facts=(FactName.ESCALATION_TRIGGERED, FactName.HUMAN_HANDOFF_INITIATED),
        conditions=EvaluationCondition(
            trigger_fact=FactName.ESCALATION_TRIGGERED,
            required_fact=FactName.HUMAN_HANDOFF_INITIATED,
            required_order="after",
        ),
        status=PolicyStatus.DRAFT,
    ),
)


def policy_templates() -> tuple[PolicyDefinition, ...]:
    """Return immutable, unapproved example policies for draft creation/review."""
    return _TEMPLATES
