"""Persistence and worker operations for deterministic risk scoring."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from src.core.config import settings
from src.db.models import (
    FindingCase,
    FindingOccurrence,
    RiskGenerationJob,
    RiskModelApprovalEvent,
    RiskModelVersion,
    RiskScoreSnapshot,
)
from src.risk.scoring import aggregate_case, canonical_fingerprint, score_occurrence_inputs, validate_model_definition
from src.risk.locking import lock_risk_model_identity

MAX_RISK_ATTEMPTS = settings.risk_generation_max_attempts


def register_model_version(
    db: Session, *, model_scope: str, model_scope_id: str, model_id: str, model_version: int,
    scoring_contract_version: int, definition: dict[str, Any],
) -> RiskModelVersion:
    """Insert an immutable definition after validating its structure."""
    validate_model_definition(definition)
    fingerprint = canonical_fingerprint({
        "model_scope": model_scope, "model_scope_id": model_scope_id, "model_id": model_id,
        "model_version": model_version, "scoring_contract_version": scoring_contract_version,
        "definition": definition,
    })
    row = RiskModelVersion(
        model_scope=model_scope, model_scope_id=model_scope_id, model_id=model_id,
        model_version=model_version, scoring_contract_version=scoring_contract_version,
        definition=definition, definition_fingerprint=fingerprint,
    )
    db.add(row)
    db.flush()
    return row


def record_model_event(
    db: Session, *, model_scope: str, model_scope_id: str, model_id: str, model_version: int,
    event_type: str, actor_id: str, approval_reference: str,
) -> RiskModelApprovalEvent:
    """Append lifecycle events while holding the model identity advisory lock.

    Risk workers acquire this same transaction-scoped lock and retain it until
    their scoring transaction commits, so revocation and score persistence have
    a serial order without requiring UPDATE on the immutable model row.
    """
    if event_type not in {"approved", "revoked"}:
        raise ValueError("unsupported_model_lifecycle_event")
    identity = (model_scope, model_scope_id, model_id, model_version)
    lock_risk_model_identity(db, model_scope, model_scope_id, model_id, model_version)
    model = db.scalar(
        select(RiskModelVersion).where(
            RiskModelVersion.model_scope == model_scope,
            RiskModelVersion.model_scope_id == model_scope_id,
            RiskModelVersion.model_id == model_id,
            RiskModelVersion.model_version == model_version,
        )
    )
    if model is None:
        raise ValueError("risk_model_version_not_found")
    latest = db.scalar(
        select(RiskModelApprovalEvent).where(
            RiskModelApprovalEvent.model_scope == identity[0],
            RiskModelApprovalEvent.model_scope_id == identity[1],
            RiskModelApprovalEvent.model_id == identity[2],
            RiskModelApprovalEvent.model_version == identity[3],
        ).order_by(RiskModelApprovalEvent.event_sequence.desc()).limit(1)
    )
    if (event_type == "approved" and latest is not None and latest.event_type == "approved") or (
        event_type == "revoked" and (latest is None or latest.event_type != "approved")
    ):
        raise ValueError("invalid_model_approval_transition")
    event = RiskModelApprovalEvent(
        model_scope=identity[0], model_scope_id=identity[1], model_id=identity[2],
        model_version=identity[3], event_sequence=(latest.event_sequence + 1 if latest else 1),
        event_type=event_type, actor_id=actor_id, approval_reference=approval_reference,
    )
    db.add(event)
    db.flush()
    return event


def _requested_identity(tenant_id: str) -> tuple[str, str, str, int] | None:
    if settings.risk_model_id is None:
        return None
    scope, scope_id, model_id, version = (
        settings.risk_model_scope, settings.risk_model_scope_id,
        settings.risk_model_id, settings.risk_model_version,
    )
    if scope == "tenant" and scope_id != tenant_id:
        return (scope, scope_id, model_id, version)  # database check rejects cross-tenant identity
    return (scope, scope_id, model_id, version)


def enqueue_occurrence_job(
    db: Session, occurrence: FindingOccurrence, *, identity: tuple[str, str, str, int] | None = None,
) -> RiskGenerationJob | None:
    """Pin configured model identity now; no latest-model lookup occurs in a worker."""
    identity = identity or _requested_identity(occurrence.tenant_id)
    if identity is None:
        return None
    scope, scope_id, model_id, version = identity
    if scope == "tenant" and scope_id != occurrence.tenant_id:
        return None
    input_snapshot = {
        "occurrence_id": occurrence.occurrence_id, "tenant_id": occurrence.tenant_id,
        "finding_type": occurrence.finding_type, "outcome": occurrence.outcome,
        "severity": occurrence.severity, "evidence_integrity_status": occurrence.evidence_integrity_status,
        "model": {"scope": scope, "scope_id": scope_id, "id": model_id, "version": version},
    }
    model = db.get(RiskModelVersion, identity)
    resolved = identity if model is not None else None
    approval = None
    initial_status = "pending" if model is not None else "mapping_review"
    error_code = None if model is not None else "unknown_model_version"
    if model is not None:
        latest = db.scalar(select(RiskModelApprovalEvent).where(
            RiskModelApprovalEvent.model_scope == scope,
            RiskModelApprovalEvent.model_scope_id == scope_id,
            RiskModelApprovalEvent.model_id == model_id,
            RiskModelApprovalEvent.model_version == version,
        ).order_by(RiskModelApprovalEvent.event_sequence.desc()).limit(1))
        if latest is None or latest.event_type != "approved":
            initial_status, error_code = "mapping_review", "model_not_approved"
        else:
            approval = latest.id
    input_snapshot["approval_event_id"] = approval
    fingerprint = canonical_fingerprint(input_snapshot)
    values = {
        "tenant_id": occurrence.tenant_id, "occurrence_id": occurrence.occurrence_id,
        "case_id": None, "model_scope": scope, "model_scope_id": scope_id,
        "model_id": model_id, "model_version": version,
        "resolved_model_scope": resolved[0] if resolved else None,
        "resolved_model_scope_id": resolved[1] if resolved else None,
        "resolved_model_id": resolved[2] if resolved else None,
        "resolved_model_version": resolved[3] if resolved else None,
        "approval_event_id": approval, "input_fingerprint": fingerprint,
        "status": initial_status, "last_error_code": error_code,
        "last_error_metadata": {"requested_model": input_snapshot["model"]} if error_code else {},
        "processed_at": datetime.now(timezone.utc) if initial_status != "pending" else None,
    }
    db.execute(pg_insert(RiskGenerationJob).values(**values).on_conflict_do_nothing())
    return db.scalar(select(RiskGenerationJob).where(
        RiskGenerationJob.tenant_id == occurrence.tenant_id,
        RiskGenerationJob.occurrence_id == occurrence.occurrence_id,
        RiskGenerationJob.model_scope == scope, RiskGenerationJob.model_scope_id == scope_id,
        RiskGenerationJob.model_id == model_id, RiskGenerationJob.model_version == version,
        RiskGenerationJob.input_fingerprint == fingerprint,
    ))


def requeue_model_review_job(
    db: Session, job_id: int, *,
    model_identity: tuple[str, str, str, int] | None = None,
) -> RiskGenerationJob:
    """Create an explicit new job pinned to the currently approved model event.

    The original diagnostic job is left terminal and unchanged. Callers may name
    a newer model version explicitly; no version or approval is selected by a worker.
    """
    job = db.scalar(select(RiskGenerationJob).where(RiskGenerationJob.id == job_id).with_for_update())
    if job is None or job.status != "mapping_review":
        raise ValueError("risk_job_not_in_mapping_review")
    identity = model_identity or (job.model_scope, job.model_scope_id, job.model_id, job.model_version)
    # Keep the job row lock first, matching project_pending_batch. Model
    # lifecycle writers take this same advisory lock before reading approval
    # history, so requeue does not need UPDATE privilege on immutable models.
    lock_risk_model_identity(db, *identity)
    model = db.scalar(select(RiskModelVersion).where(
        RiskModelVersion.model_scope == identity[0],
        RiskModelVersion.model_scope_id == identity[1],
        RiskModelVersion.model_id == identity[2],
        RiskModelVersion.model_version == identity[3],
    ))
    if model is None:
        raise ValueError("risk_model_version_not_found")
    latest = db.scalar(select(RiskModelApprovalEvent).where(
        RiskModelApprovalEvent.model_scope == identity[0],
        RiskModelApprovalEvent.model_scope_id == identity[1],
        RiskModelApprovalEvent.model_id == identity[2],
        RiskModelApprovalEvent.model_version == identity[3],
    ).order_by(RiskModelApprovalEvent.event_sequence.desc()).limit(1))
    if latest is None or latest.event_type != "approved":
        raise ValueError("risk_model_version_not_approved")
    if identity[0] == "tenant" and identity[1] != job.tenant_id:
        raise ValueError("risk_model_tenant_scope_mismatch")

    target_values: dict[str, Any]
    target_state: dict[str, Any]
    if job.occurrence_id is not None:
        occurrence = db.get(FindingOccurrence, job.occurrence_id)
        if occurrence is None or occurrence.tenant_id != job.tenant_id:
            raise ValueError("risk_job_target_scope_mismatch")
        target_values = {"occurrence_id": occurrence.occurrence_id, "case_id": None}
        target_state = {
            "occurrence_id": occurrence.occurrence_id, "tenant_id": occurrence.tenant_id,
            "finding_type": occurrence.finding_type, "outcome": occurrence.outcome,
            "severity": occurrence.severity,
            "evidence_integrity_status": occurrence.evidence_integrity_status,
        }
    else:
        case = db.scalar(select(FindingCase).where(
            FindingCase.tenant_id == job.tenant_id, FindingCase.id == job.case_id,
        ))
        if case is None:
            raise ValueError("risk_job_target_scope_mismatch")
        items = _case_items(db, case, identity)
        target_values = {"occurrence_id": None, "case_id": case.id}
        target_state = {
            "tenant_id": case.tenant_id, "case_id": case.id, "case_status": case.status,
            "case_version": case.version, "model": identity,
            "occurrences": [
                {"id": item["occurrence_id"],
                 "snapshot": None if item["snapshot"] is None else item["snapshot"]["input_fingerprint"]}
                for item in items
            ],
        }
    fingerprint_state = (
        {**target_state, "approval_event_id": latest.id}
        if job.case_id is not None
        else {
            **target_state,
            "model": {"scope": identity[0], "scope_id": identity[1], "id": identity[2],
                      "version": identity[3]},
            "approval_event_id": latest.id,
        }
    )
    fingerprint = canonical_fingerprint(fingerprint_state)
    values = {
        "tenant_id": job.tenant_id, **target_values,
        "model_scope": identity[0], "model_scope_id": identity[1],
        "model_id": identity[2], "model_version": identity[3],
        "resolved_model_scope": identity[0], "resolved_model_scope_id": identity[1],
        "resolved_model_id": identity[2], "resolved_model_version": identity[3],
        "approval_event_id": latest.id, "input_fingerprint": fingerprint,
        "status": "pending", "last_error_metadata": {"requeued_from_job_id": job.id},
    }
    db.execute(pg_insert(RiskGenerationJob).values(**values).on_conflict_do_nothing())
    return db.scalar(select(RiskGenerationJob).where(
        RiskGenerationJob.tenant_id == job.tenant_id,
        RiskGenerationJob.occurrence_id == target_values["occurrence_id"],
        RiskGenerationJob.case_id == target_values["case_id"],
        RiskGenerationJob.model_scope == identity[0],
        RiskGenerationJob.model_scope_id == identity[1],
        RiskGenerationJob.model_id == identity[2],
        RiskGenerationJob.model_version == identity[3],
        RiskGenerationJob.input_fingerprint == fingerprint,
    ))


def _case_items(db: Session, case: FindingCase, identity: tuple[str, str, str, int]) -> list[dict[str, Any]]:
    occurrences = db.scalars(select(FindingOccurrence).where(
        FindingOccurrence.tenant_id == case.tenant_id,
        FindingOccurrence.case_id == case.id,
    ).order_by(FindingOccurrence.occurrence_id)).all()
    items = []
    for occurrence in occurrences:
        snapshot = db.scalar(select(RiskScoreSnapshot).where(
            RiskScoreSnapshot.tenant_id == case.tenant_id,
            RiskScoreSnapshot.occurrence_id == occurrence.occurrence_id,
            RiskScoreSnapshot.model_scope == identity[0],
            RiskScoreSnapshot.model_scope_id == identity[1],
            RiskScoreSnapshot.model_id == identity[2],
            RiskScoreSnapshot.model_version == identity[3],
        ))
        items.append({
            "occurrence_id": occurrence.occurrence_id,
            "finding_tier": "confirmed_violation" if occurrence.finding_type == "policy_violation"
            else "unresolved_evidence",
            "snapshot": None if snapshot is None else {
                "id": snapshot.id, "scoring_status": snapshot.scoring_status, "score": snapshot.score,
                "score_band": snapshot.score_band,
                "evidence_integrity_status": snapshot.evidence_integrity_status,
                "review_required": snapshot.review_required,
                "requires_integrity_review": snapshot.requires_integrity_review,
                "input_fingerprint": snapshot.input_fingerprint,
            },
        })
    return items


def _enqueue_case_job(
    db: Session, case: FindingCase, identity: tuple[str, str, str, int], approval_event_id: int,
) -> RiskGenerationJob | None:
    items = _case_items(db, case, identity)
    state = {
        "tenant_id": case.tenant_id, "case_id": case.id, "case_status": case.status,
        "case_version": case.version, "model": identity,
        "approval_event_id": approval_event_id,
        "occurrences": [
            {"id": item["occurrence_id"],
             "snapshot": None if item["snapshot"] is None else item["snapshot"]["input_fingerprint"]}
            for item in items
        ],
    }
    fingerprint = canonical_fingerprint(state)
    values = {
        "tenant_id": case.tenant_id, "occurrence_id": None, "case_id": case.id,
        "model_scope": identity[0], "model_scope_id": identity[1],
        "model_id": identity[2], "model_version": identity[3],
        "resolved_model_scope": identity[0], "resolved_model_scope_id": identity[1],
        "resolved_model_id": identity[2], "resolved_model_version": identity[3],
        "approval_event_id": approval_event_id, "input_fingerprint": fingerprint,
        "status": "pending",
    }
    db.execute(pg_insert(RiskGenerationJob).values(**values).on_conflict_do_nothing())
    return db.scalar(select(RiskGenerationJob).where(
        RiskGenerationJob.tenant_id == case.tenant_id, RiskGenerationJob.case_id == case.id,
        RiskGenerationJob.model_scope == identity[0], RiskGenerationJob.model_scope_id == identity[1],
        RiskGenerationJob.model_id == identity[2], RiskGenerationJob.model_version == identity[3],
        RiskGenerationJob.input_fingerprint == fingerprint,
    ))


def _persist_occurrence(db: Session, job: RiskGenerationJob, model: RiskModelVersion) -> str:
    occurrence = db.get(FindingOccurrence, job.occurrence_id)
    if occurrence is None or occurrence.tenant_id != job.tenant_id:
        job.status, job.last_error_code = "mapping_review", "tenant_scope_failure"
        job.last_error_metadata = {"target_missing_or_scope_mismatch": True}
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    result = score_occurrence_inputs(
        finding_type=occurrence.finding_type, outcome=occurrence.outcome, severity=occurrence.severity,
        evidence_integrity_status=occurrence.evidence_integrity_status,
        model_definition=model.definition,
    )
    snapshot_input = {
        "tenant_id": occurrence.tenant_id, "occurrence_id": occurrence.occurrence_id,
        "finding_type": occurrence.finding_type, "outcome": occurrence.outcome,
        "severity": occurrence.severity, "evidence_integrity_status": occurrence.evidence_integrity_status,
        "policy_id": occurrence.policy_id, "policy_version": occurrence.policy_version,
        "model": {"scope": job.model_scope, "scope_id": job.model_scope_id,
                  "id": job.model_id, "version": job.model_version},
        "approval_event_id": job.approval_event_id,
        "model_definition_fingerprint": model.definition_fingerprint,
    }
    fingerprint = canonical_fingerprint(snapshot_input)
    db.execute(pg_insert(RiskScoreSnapshot).values(
        tenant_id=occurrence.tenant_id, occurrence_id=occurrence.occurrence_id, case_id=None,
        model_scope=job.model_scope, model_scope_id=job.model_scope_id,
        model_id=job.model_id, model_version=job.model_version,
        approval_event_id=job.approval_event_id,
        finding_tier=result["finding_tier"], scoring_status=result["scoring_status"],
        score=result["score"], score_band=result["score_band"],
        tier_scoring_status=None, active_priority_status=None,
        selected_priority_tier=None, selected_priority_score=None,
        evidence_integrity_status=result["evidence_integrity_status"],
        review_required=result["review_required"],
        requires_integrity_review=result["requires_integrity_review"],
        review_classifications=result["review_classifications"], reason_codes=result["reason_codes"],
        dimension_breakdown=result["dimension_breakdown"], tier_breakdown=None, integrity_breakdown=None,
        input_snapshot={**snapshot_input, "result": result},
        input_fingerprint=fingerprint,
    ).on_conflict_do_nothing())
    job.status = "unscored" if result["scoring_status"] == "unscored" else "completed"
    job.processed_at = datetime.now(timezone.utc)
    job.attempt_count += 1
    event = db.get(RiskModelApprovalEvent, job.approval_event_id)
    if event is not None and event.event_type == "approved":
        case = db.scalar(select(FindingCase).where(
            FindingCase.tenant_id == occurrence.tenant_id,
            FindingCase.id == occurrence.case_id,
        ))
        if case is not None:
            _enqueue_case_job(db, case, (job.model_scope, job.model_scope_id, job.model_id, job.model_version), event.id)
    return job.status


def _persist_case(db: Session, job: RiskGenerationJob, model: RiskModelVersion) -> str:
    case = db.scalar(select(FindingCase).where(
        FindingCase.tenant_id == job.tenant_id, FindingCase.id == job.case_id,
    ))
    if case is None:
        job.status, job.last_error_code = "mapping_review", "tenant_scope_failure"
        job.last_error_metadata = {"target_missing_or_scope_mismatch": True}
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    identity = (job.model_scope, job.model_scope_id, job.model_id, job.model_version)
    items = _case_items(db, case, identity)
    if not any(item["snapshot"] is not None for item in items):
        return "pending"
    expected = canonical_fingerprint({
        "tenant_id": case.tenant_id, "case_id": case.id, "case_status": case.status,
        "case_version": case.version, "model": identity,
        "approval_event_id": job.approval_event_id,
        "occurrences": [
            {"id": item["occurrence_id"],
             "snapshot": None if item["snapshot"] is None else item["snapshot"]["input_fingerprint"]}
            for item in items
        ],
    })
    if expected != job.input_fingerprint:
        job.status, job.last_error_code = "completed", "superseded_input_fingerprint"
        job.last_error_metadata = {"current_input_fingerprint": expected}
        job.processed_at = datetime.now(timezone.utc)
        _enqueue_case_job(db, case, identity, job.approval_event_id)
        return "completed"
    aggregate = aggregate_case(case_status=case.status, occurrences=items, model_definition=model.definition)
    if aggregate is None:
        return "pending"
    integrity_rows = aggregate["integrity_breakdown"]
    snapshot_input = {
        "tenant_id": case.tenant_id, "case_id": case.id, "case_status": case.status,
        "case_version": case.version, "model": identity,
        "model_definition_fingerprint": model.definition_fingerprint,
        "approval_event_id": job.approval_event_id,
        "occurrences": [
            {"id": item["occurrence_id"],
             "snapshot": None if item["snapshot"] is None else item["snapshot"]["input_fingerprint"]}
            for item in items
        ],
        "aggregate": aggregate,
    }
    fingerprint = canonical_fingerprint(snapshot_input)
    db.execute(pg_insert(RiskScoreSnapshot).values(
        tenant_id=case.tenant_id, occurrence_id=None, case_id=case.id,
        model_scope=job.model_scope, model_scope_id=job.model_scope_id,
        model_id=job.model_id, model_version=job.model_version,
        approval_event_id=job.approval_event_id,
        finding_tier=None, scoring_status=None, score=None, score_band=None,
        tier_scoring_status=aggregate["tier_scoring_status"],
        active_priority_status=aggregate["active_priority_status"],
        selected_priority_tier=aggregate["selected_priority_tier"],
        selected_priority_score=aggregate["selected_priority_score"],
        evidence_integrity_status=None,
        review_required=aggregate["review_required"],
        requires_integrity_review=aggregate["requires_integrity_review"],
        review_classifications=[], reason_codes=[],
        dimension_breakdown={}, tier_breakdown=aggregate["tier_breakdown"],
        integrity_breakdown=integrity_rows, input_snapshot=snapshot_input,
        input_fingerprint=fingerprint,
    ).on_conflict_do_nothing())
    job.status, job.processed_at = "completed", datetime.now(timezone.utc)
    job.attempt_count += 1
    return "completed"


def project_risk_job(db: Session, job: RiskGenerationJob) -> str:
    """Process one pinned job while serializing against model revocation.

    The model identity advisory lock remains held in the caller's transaction
    through snapshot insertion and job-state persistence. Lifecycle writers take
    that same lock, so workers do not need UPDATE privileges on model definitions.
    """
    if job.resolved_model_scope is None:
        job.status = "mapping_review"
        job.last_error_code = "unknown_model_version"
        job.last_error_metadata = {"requested_model": {
            "scope": job.model_scope, "scope_id": job.model_scope_id,
            "model_id": job.model_id, "version": job.model_version,
        }}
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    model_identity = (
        job.resolved_model_scope, job.resolved_model_scope_id,
        job.resolved_model_id, job.resolved_model_version,
    )
    lock_risk_model_identity(db, *model_identity)
    model = db.scalar(select(RiskModelVersion).where(
        RiskModelVersion.model_scope == model_identity[0],
        RiskModelVersion.model_scope_id == model_identity[1],
        RiskModelVersion.model_id == model_identity[2],
        RiskModelVersion.model_version == model_identity[3],
    ))
    approval = db.get(RiskModelApprovalEvent, job.approval_event_id) if job.approval_event_id else None
    if model is None:
        job.status, job.last_error_code = "mapping_review", "unknown_model_version"
        job.last_error_metadata = {"requested_model": model_identity}
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    if approval is None or approval.event_type != "approved":
        job.status, job.last_error_code = "mapping_review", "model_not_approved"
        job.last_error_metadata = {"model_version": model_identity}
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    if (approval.model_scope, approval.model_scope_id, approval.model_id, approval.model_version) != model_identity:
        job.status, job.last_error_code = "mapping_review", "pinned_approval_scope_mismatch"
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    effective_approval = db.scalar(select(RiskModelApprovalEvent).where(
        RiskModelApprovalEvent.model_scope == model_identity[0],
        RiskModelApprovalEvent.model_scope_id == model_identity[1],
        RiskModelApprovalEvent.model_id == model_identity[2],
        RiskModelApprovalEvent.model_version == model_identity[3],
    ).order_by(RiskModelApprovalEvent.event_sequence.desc()).limit(1))
    if effective_approval is None or effective_approval.id != approval.id:
        later_revocation = db.scalar(select(RiskModelApprovalEvent).where(
            RiskModelApprovalEvent.model_scope == model_identity[0],
            RiskModelApprovalEvent.model_scope_id == model_identity[1],
            RiskModelApprovalEvent.model_id == model_identity[2],
            RiskModelApprovalEvent.model_version == model_identity[3],
            RiskModelApprovalEvent.event_sequence > approval.event_sequence,
            RiskModelApprovalEvent.event_type == "revoked",
        ).order_by(RiskModelApprovalEvent.event_sequence.desc()).limit(1))
        job.status = "mapping_review"
        job.last_error_code = (
            "model_revoked" if later_revocation is not None
            else "model_approval_superseded"
        )
        job.last_error_metadata = {
            "pinned_approval_event_id": approval.id,
            "effective_approval_event_id": effective_approval.id if effective_approval else None,
            "effective_event_type": effective_approval.event_type if effective_approval else None,
            "revocation_event_id": later_revocation.id if later_revocation else None,
        }
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    try:
        validate_model_definition(model.definition)
    except ValueError as exc:
        job.status, job.last_error_code = "mapping_review", "invalid_model_definition"
        job.last_error_metadata = {"reason": str(exc)}
        job.processed_at = datetime.now(timezone.utc)
        return "mapping_review"
    if job.occurrence_id is not None:
        return _persist_occurrence(db, job, model)
    return _persist_case(db, job, model)


def project_pending_batch(*, session_factory: sessionmaker, batch_size: int = 25) -> tuple[int, int]:
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    completed = failed = 0
    with session_factory.begin() as db:
        jobs = db.scalars(
            select(RiskGenerationJob).where(RiskGenerationJob.status == "pending")
            .order_by(RiskGenerationJob.id).limit(batch_size).with_for_update(skip_locked=True)
        ).all()
        for job in jobs:
            try:
                with db.begin_nested():
                    result = project_risk_job(db, job)
                    db.flush()
                if result != "pending":
                    completed += 1
            except Exception as exc:
                job.attempt_count += 1
                job.last_error_code = "risk_projection_failed"
                original = getattr(exc, "orig", None)
                diagnostic = getattr(original, "diag", None)
                job.last_error_metadata = {
                    "error_class": type(exc).__name__,
                    "sqlstate": getattr(original, "sqlstate", None),
                    "constraint": getattr(diagnostic, "constraint_name", None),
                }
                if job.attempt_count >= MAX_RISK_ATTEMPTS:
                    job.status = "failed"
                    job.processed_at = datetime.now(timezone.utc)
                db.flush()
                failed += 1
    return completed, failed
