"""Pure deterministic risk scoring and case aggregation primitives."""

from __future__ import annotations

import hashlib
import json
from typing import Any

VALID_FINDING_TYPES = {"policy_violation", "unresolved_evidence"}
VALID_OUTCOMES = {"violation", "inconclusive"}
VALID_SEVERITIES = ("low", "medium", "high", "critical")
VALID_INTEGRITY = {"verified", "quarantined", "not_present"}
TIER_FOR_FINDING = {
    "policy_violation": "confirmed_violation",
    "unresolved_evidence": "unresolved_evidence",
}


def canonical_fingerprint(value: Any) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def validate_model_definition(definition: dict[str, Any]) -> None:
    """Reject incomplete or non-monotonic definitions before they can be approved."""
    if not isinstance(definition, dict):
        raise ValueError("model_definition_must_be_object")
    mapping = definition.get("severity_mapping")
    if not isinstance(mapping, dict) or set(mapping) != set(VALID_SEVERITIES):
        raise ValueError("severity_mapping_must_define_all_values")
    values = [mapping[key] for key in VALID_SEVERITIES]
    if any(type(value) is not int or not 0 <= value <= 100 for value in values):
        raise ValueError("severity_mapping_values_must_be_integer_0_to_100")
    if values != sorted(values):
        raise ValueError("severity_mapping_must_be_monotonic")
    bands = definition.get("score_bands")
    if bands is not None:
        if not isinstance(bands, dict) or set(bands) - {"low", "medium", "high", "critical"}:
            raise ValueError("invalid_score_bands")
        intervals = []
        for name, bounds in bands.items():
            if (not isinstance(bounds, list) or len(bounds) != 2
                    or any(type(v) is not int for v in bounds)
                    or not 0 <= bounds[0] <= bounds[1] <= 100):
                raise ValueError("score_band_bounds_must_be_integer_pairs_0_to_100")
            intervals.append((bounds[0], bounds[1], name))
        intervals.sort()
        if any(right[0] <= left[1] for left, right in zip(intervals, intervals[1:])):
            raise ValueError("score_bands_must_not_overlap")
    ordering = definition.get("priority_ordering")
    if ordering not in (None, "tier_first", "score_first"):
        raise ValueError("invalid_priority_ordering")


def score_occurrence_inputs(
    *, finding_type: Any, outcome: Any, severity: Any, evidence_integrity_status: Any,
    model_definition: dict[str, Any],
) -> dict[str, Any]:
    """Return an auditable result; invalid inputs are unscored, never defaulted."""
    reasons: list[str] = []
    missing: list[str] = []
    review_required = False
    requires_integrity_review = False

    for name, value in (("finding_type", finding_type), ("outcome", outcome),
                        ("severity", severity), ("evidence_integrity_status", evidence_integrity_status)):
        if value is None:
            missing.append(name)
            reasons.append(f"missing_{name}")
    if finding_type is not None and finding_type not in VALID_FINDING_TYPES:
        reasons.append("unsupported_finding_type")
    if outcome is not None and outcome not in VALID_OUTCOMES:
        reasons.append("unsupported_outcome")
    if severity is not None and severity not in VALID_SEVERITIES:
        reasons.append("unsupported_severity")
    if evidence_integrity_status is not None and evidence_integrity_status not in VALID_INTEGRITY:
        reasons.append("unsupported_evidence_integrity_status")
        requires_integrity_review = True
    if evidence_integrity_status is None:
        reasons.append("missing_evidence_integrity_status")
        requires_integrity_review = True
    if finding_type in VALID_FINDING_TYPES and outcome in VALID_OUTCOMES:
        expected = "violation" if finding_type == "policy_violation" else "inconclusive"
        if outcome != expected:
            reasons.append("finding_outcome_mismatch")

    if evidence_integrity_status == "quarantined":
        reasons.append("evidence_quarantined")
        review_required = True
        requires_integrity_review = True
    elif evidence_integrity_status == "not_present":
        reasons.append("evidence_not_present")
        review_required = True

    invalid_reasons = {
        "unsupported_finding_type", "unsupported_outcome", "unsupported_severity",
        "unsupported_evidence_integrity_status", "finding_outcome_mismatch",
    }
    if missing or invalid_reasons.intersection(reasons):
        review_required = True
        classes = set()
        if missing:
            classes.add("missing_mandatory_input")
        if invalid_reasons.intersection(reasons):
            classes.add("unsupported_input")
        if "unsupported_severity" in reasons:
            classes.add("unsupported_input_mapping")
        if "unsupported_evidence_integrity_status" in reasons or "missing_evidence_integrity_status" in reasons:
            requires_integrity_review = True
            classes.add("integrity_status_unknown")
        return {
            "finding_tier": TIER_FOR_FINDING.get(finding_type),
            "scoring_status": "unscored", "score": None, "score_band": None,
            "review_required": review_required, "requires_integrity_review": requires_integrity_review,
            "evidence_integrity_status": evidence_integrity_status if evidence_integrity_status in VALID_INTEGRITY else None,
            "review_classifications": sorted(classes), "reason_codes": sorted(set(reasons)),
            "missing_or_invalid_inputs": sorted(set(missing + reasons)),
            "dimension_breakdown": {"severity": {"value": severity, "contribution": None}},
        }

    validate_model_definition(model_definition)
    score = model_definition["severity_mapping"][severity]
    band = None
    for name, bounds in (model_definition.get("score_bands") or {}).items():
        if bounds[0] <= score <= bounds[1]:
            band = name
            break
    return {
        "finding_tier": TIER_FOR_FINDING[finding_type],
        "scoring_status": "scored", "score": score, "score_band": band,
        "review_required": review_required, "requires_integrity_review": requires_integrity_review,
        "evidence_integrity_status": evidence_integrity_status,
        "review_classifications": sorted(set(reasons)), "reason_codes": sorted(set(reasons)),
        "missing_or_invalid_inputs": [],
        "dimension_breakdown": {"severity": {"value": severity, "mapped_score": score}},
    }


def aggregate_case(
    *, case_status: str, occurrences: list[dict[str, Any]], model_definition: dict[str, Any],
) -> dict[str, Any] | None:
    """Aggregate exact occurrence snapshots; None means every item is still pending."""
    if not occurrences:
        return None
    tiers = {"confirmed_violation": [], "unresolved_evidence": []}
    integrity = {"verified": 0, "quarantined": 0, "not_present": 0, "unknown_or_unscored": 0}
    pending = 0
    for item in occurrences:
        if item.get("snapshot") is None:
            pending += 1
            continue
        snap = item["snapshot"]
        tiers[item["finding_tier"]].append(snap)
        state = snap.get("evidence_integrity_status")
        integrity[state if state in {"verified", "quarantined", "not_present"} else "unknown_or_unscored"] += 1

    snapshots = [s for group in tiers.values() for s in group]
    if not snapshots and pending:
        return None
    scored = [s for s in snapshots if s["scoring_status"] == "scored"]
    unscored_count = len(snapshots) - len(scored)
    tier_status = (
        "partial" if pending or (scored and unscored_count)
        else "unscored" if not scored
        else "complete"
    )
    breakdown = {}
    for tier, tier_snapshots in tiers.items():
        scores = [s["score"] for s in tier_snapshots if s["scoring_status"] == "scored"]
        breakdown[tier] = {
            "max_score": max(scores) if scores else None,
            "scored_count": len(scores),
            "unscored_count": sum(s["scoring_status"] == "unscored" for s in tier_snapshots),
            "pending_count": sum(1 for item in occurrences
                                 if item["finding_tier"] == tier and item.get("snapshot") is None),
        }
    needs_review = pending > 0 or any(s["review_required"] for s in snapshots)
    integrity_review = any(s["requires_integrity_review"] for s in snapshots)
    selected_tier = selected_score = None
    if case_status == "resolved":
        priority_status = "inactive_resolved"
    elif pending or unscored_count or not scored:
        priority_status = "unscored_review"
        needs_review = True
    else:
        scored_tiers = [tier for tier, item in breakdown.items() if item["scored_count"]]
        ordering = model_definition.get("priority_ordering")
        if len(scored_tiers) == 2 and ordering is None:
            priority_status = "awaiting_ordering_policy"
            needs_review = True
        else:
            if len(scored_tiers) == 1:
                selected_tier = scored_tiers[0]
            elif ordering == "tier_first":
                selected_tier = "confirmed_violation"
            else:
                selected_tier = max(scored_tiers, key=lambda t: breakdown[t]["max_score"])
            selected_score = breakdown[selected_tier]["max_score"]
            priority_status = "selected"
    return {
        "tier_scoring_status": tier_status, "active_priority_status": priority_status,
        "selected_priority_tier": selected_tier, "selected_priority_score": selected_score,
        "tier_breakdown": breakdown, "integrity_breakdown": integrity,
        "review_required": needs_review, "requires_integrity_review": integrity_review,
    }
