"""Pure risk-scoring contract tests using explicitly non-production model inputs."""

import pytest

from src.risk.scoring import aggregate_case, canonical_fingerprint, score_occurrence_inputs, validate_model_definition

TEST_MODEL = {
    "severity_mapping": {"low": 10, "medium": 30, "high": 60, "critical": 90},
    "score_bands": {"low": [0, 24], "medium": [25, 49], "high": [50, 74], "critical": [75, 100]},
    "priority_ordering": None,
}


def _score(**overrides):
    values = {
        "finding_type": "policy_violation", "outcome": "violation", "severity": "high",
        "evidence_integrity_status": "verified", "model_definition": TEST_MODEL,
    }
    values.update(overrides)
    return score_occurrence_inputs(**values)


def test_nonproduction_test_model_is_deterministic_and_bounded():
    first = _score()
    second = _score()
    assert first == second
    assert first["score"] == 60
    assert type(first["score"]) is int
    assert 0 <= first["score"] <= 100
    assert first["score_band"] == "high"
    assert canonical_fingerprint({"b": 2, "a": 1}) == canonical_fingerprint({"a": 1, "b": 2})


def test_test_model_severity_mapping_is_monotonic():
    scores = [
        _score(severity=severity)["score"]
        for severity in ("low", "medium", "high", "critical")
    ]
    assert scores == sorted(scores)


def test_finding_type_and_outcome_must_match():
    result = _score(finding_type="policy_violation", outcome="inconclusive")
    assert result["scoring_status"] == "unscored"
    assert result["score"] is None
    assert "finding_outcome_mismatch" in result["reason_codes"]


@pytest.mark.parametrize(
    ("integrity", "scoring_status", "review", "integrity_review", "score"),
    [
        ("verified", "scored", False, False, 60),
        ("quarantined", "scored", True, True, 60),
        ("not_present", "scored", True, False, 60),
        (None, "unscored", True, True, None),
        ("future_state", "unscored", True, True, None),
    ],
)
def test_integrity_gate_is_independent_from_numeric_score(
    integrity, scoring_status, review, integrity_review, score
):
    result = _score(evidence_integrity_status=integrity)
    assert (result["scoring_status"], result["review_required"],
            result["requires_integrity_review"], result["score"]) == (
        scoring_status, review, integrity_review, score
    )


def test_missing_severity_is_general_review_not_integrity_failure():
    result = _score(severity=None)
    assert result["scoring_status"] == "unscored"
    assert result["score"] is None and result["score_band"] is None
    assert result["review_required"] is True
    assert result["requires_integrity_review"] is False
    assert "missing_severity" in result["reason_codes"]


def test_invalid_model_mapping_is_rejected_without_defaults():
    with pytest.raises(ValueError, match="severity_mapping_must_define_all_values"):
        validate_model_definition({"severity_mapping": {"low": 1}})
    with pytest.raises(ValueError, match="severity_mapping_must_be_monotonic"):
        validate_model_definition({
            "severity_mapping": {"low": 10, "medium": 30, "high": 20, "critical": 90}
        })


def _snapshot(tier, score, integrity="verified", *, review=False, integrity_review=False):
    return {
        "finding_tier": tier, "snapshot": {
            "scoring_status": "scored", "score": score, "score_band": None,
            "evidence_integrity_status": integrity, "review_required": review,
            "requires_integrity_review": integrity_review,
        },
    }


def test_case_keeps_both_tier_maxima_without_invented_precedence():
    result = aggregate_case(case_status="open", occurrences=[
        _snapshot("confirmed_violation", 20),
        _snapshot("unresolved_evidence", 90),
    ], model_definition=TEST_MODEL)
    assert result["tier_breakdown"]["confirmed_violation"]["max_score"] == 20
    assert result["tier_breakdown"]["unresolved_evidence"]["max_score"] == 90
    assert result["active_priority_status"] == "awaiting_ordering_policy"
    assert result["selected_priority_tier"] is None
    assert result["selected_priority_score"] is None


def test_case_integrity_counts_and_selected_priority_can_coexist():
    result = aggregate_case(case_status="open", occurrences=[
        _snapshot("confirmed_violation", 60, "quarantined", review=True, integrity_review=True),
    ], model_definition=TEST_MODEL)
    assert result["active_priority_status"] == "selected"
    assert result["selected_priority_score"] == 60
    assert result["requires_integrity_review"] is True
    assert result["integrity_breakdown"]["quarantined"] == 1


def test_all_pending_case_has_no_snapshot_result():
    assert aggregate_case(
        case_status="open",
        occurrences=[{"finding_tier": "confirmed_violation", "snapshot": None}],
        model_definition=TEST_MODEL,
    ) is None


def test_partial_unscored_and_resolved_case_statuses():
    scored = _snapshot("confirmed_violation", 60)
    unscored = {"finding_tier": "unresolved_evidence", "snapshot": {
        "scoring_status": "unscored", "score": None, "score_band": None,
        "evidence_integrity_status": None, "review_required": True,
        "requires_integrity_review": True,
    }}
    partial = aggregate_case(case_status="open", occurrences=[scored, unscored], model_definition=TEST_MODEL)
    assert partial["tier_scoring_status"] == "partial"
    assert partial["active_priority_status"] == "unscored_review"
    assert partial["integrity_breakdown"]["unknown_or_unscored"] == 1
    resolved = aggregate_case(case_status="resolved", occurrences=[scored], model_definition=TEST_MODEL)
    assert resolved["active_priority_status"] == "inactive_resolved"
    assert resolved["selected_priority_score"] is None


def test_case_ordering_can_be_enabled_by_explicit_test_model():
    result = aggregate_case(case_status="open", occurrences=[
        _snapshot("confirmed_violation", 20), _snapshot("unresolved_evidence", 90),
    ], model_definition={**TEST_MODEL, "priority_ordering": "tier_first"})
    assert result["active_priority_status"] == "selected"
    assert result["selected_priority_tier"] == "confirmed_violation"
