"""Idempotent finding projection from durable evaluation and replay records."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session, sessionmaker

from src.db.models import (
    ConversationEvaluationReplay,
    EvaluationRun,
    FindingCase,
    FindingCaseEvent,
    FindingGenerationJob,
    FindingOccurrence,
    VoiceEvent,
)
from src.schemas.events import EvidenceReference, make_evidence_reference

FINDING_CONTRACT_VERSION = 1
MAX_PROJECTION_ATTEMPTS = 8
ALLOWED_OUTCOMES = {"pass", "violation", "inconclusive", "not_applicable"}
ALLOWED_SEVERITIES = {"low", "medium", "high", "critical"}


def finding_type_for_outcome(outcome: str) -> str | None:
    """Map known policy outcomes; unknown outcomes are deliberately rejected."""
    if outcome == "violation":
        return "policy_violation"
    if outcome == "inconclusive":
        return "unresolved_evidence"
    if outcome in {"pass", "not_applicable"}:
        return None
    raise ValueError("unknown_evaluation_outcome")


def enqueue_evaluation_run(db: Session, row: EvaluationRun) -> None:
    """Queue an evaluation source in the same transaction that persists it."""
    if row.status == "failed":
        return
    db.execute(
        pg_insert(FindingGenerationJob)
        .values(
            source_type="evaluation_run",
            source_key=str(row.id),
            tenant_id=row.tenant_id,
            evaluation_run_id=row.id,
            status="pending",
        )
        .on_conflict_do_nothing(index_elements=["source_type", "source_key"])
    )


def enqueue_conversation_replay(db: Session, row: ConversationEvaluationReplay) -> None:
    """Queue a replay source in the same transaction that persists it."""
    db.execute(
        pg_insert(FindingGenerationJob)
        .values(
            source_type="conversation_replay",
            source_key=row.replay_id,
            tenant_id=row.tenant_id,
            replay_id=row.replay_id,
            status="pending",
        )
        .on_conflict_do_nothing(index_elements=["source_type", "source_key"])
    )


def _digest_occurrence(source_type: str, source_key: str, finding_type: str) -> str:
    identity = {
        "finding_contract_version": FINDING_CONTRACT_VERSION,
        "finding_type": finding_type,
        "source_key": source_key,
        "source_type": source_type,
    }
    canonical = json.dumps(identity, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _mark_mapping_review(job: FindingGenerationJob, code: str, **metadata: Any) -> str:
    job.status = "mapping_review"
    job.last_error_code = code
    job.last_error_metadata = metadata
    job.processed_at = datetime.now(timezone.utc)
    return "mapping_review"


def _read_source(db: Session, job: FindingGenerationJob) -> tuple[dict[str, Any] | None, str | None]:
    if job.source_type == "evaluation_run" and job.evaluation_run_id is not None:
        row = db.get(EvaluationRun, job.evaluation_run_id)
        if row is None or row.tenant_id != job.tenant_id or str(row.id) != job.source_key:
            return None, "source_record_missing_or_scope_mismatch"
        return {
            "tenant_id": row.tenant_id,
            "conversation_id": row.conversation_id,
            "policy_id": row.policy_id,
            "policy_version": row.policy_version,
            "outcome": row.outcome,
            "status": row.status,
            "reason_code": row.reason_code,
            "result": row.result,
            "severity": (row.result or {}).get("severity") if isinstance(row.result, dict) else None,
            "evidence": (row.result or {}).get("evidence") if isinstance(row.result, dict) else None,
            "occurred_at": row.evaluated_at,
        }, None
    if job.source_type == "conversation_replay" and job.replay_id is not None:
        row = db.get(ConversationEvaluationReplay, job.replay_id)
        if row is None or row.tenant_id != job.tenant_id or row.replay_id != job.source_key:
            return None, "source_record_missing_or_scope_mismatch"
        evaluation = row.result.get("evaluation") if isinstance(row.result, dict) else None
        if not isinstance(evaluation, dict):
            evaluation = {}
        return {
            "tenant_id": row.tenant_id,
            "conversation_id": row.conversation_id,
            "policy_id": row.policy_id,
            "policy_version": row.policy_version,
            "outcome": row.outcome,
            "status": "completed",
            "reason_code": evaluation.get("reason_code"),
            "result": evaluation,
            "severity": evaluation.get("severity"),
            "evidence": evaluation.get("evidence"),
            "occurred_at": row.created_at,
        }, None
    return None, "invalid_source_identity"


def _verify_evidence(
    db: Session,
    *,
    references: Any,
    tenant_id: str,
    conversation_id: str,
    outcome: str,
) -> tuple[list[dict[str, Any]], str, str | None, dict[str, Any]]:
    if not isinstance(references, list):
        return [], "quarantined", "malformed_evidence_list", {}
    if not references:
        if outcome == "violation":
            return [], "quarantined", "missing_violation_evidence", {}
        return [], "not_present", None, {}

    verified: list[dict[str, Any]] = []
    for index, raw_reference in enumerate(references):
        try:
            reference = EvidenceReference.model_validate(raw_reference)
        except Exception:
            return verified, "quarantined", "invalid_evidence_reference", {"reference_index": index}
        event = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == reference.event_id))
        if event is None:
            return verified, "quarantined", "evidence_event_missing", {"reference_index": index}
        if event.tenant_id != tenant_id or event.conversation_id != conversation_id:
            return verified, "quarantined", "evidence_scope_mismatch", {"reference_index": index}
        if event.sequence_no != reference.sequence_no:
            return verified, "quarantined", "evidence_sequence_mismatch", {"reference_index": index}
        try:
            expected = make_evidence_reference(
                event.event_id,
                event.sequence_no,
                event.text,
                start_byte=reference.start_byte,
                end_byte=reference.end_byte,
            )
        except ValueError:
            return verified, "quarantined", "evidence_offsets_invalid", {"reference_index": index}
        if expected != reference:
            return verified, "quarantined", "evidence_hash_mismatch", {"reference_index": index}
        verified.append(reference.model_dump(mode="json"))
    return verified, "verified", None, {}


def _case_for_update(db: Session, source: dict[str, Any], finding_type: str) -> tuple[FindingCase, bool]:
    now = source["occurred_at"]
    inserted_id = db.scalar(
        pg_insert(FindingCase)
        .values(
            tenant_id=source["tenant_id"],
            conversation_id=source["conversation_id"],
            policy_id=source["policy_id"],
            finding_type=finding_type,
            status="open",
            occurrence_count=0,
            first_seen_at=now,
            last_seen_at=now,
            version=0,
            created_at=datetime.now(timezone.utc),
            updated_at=datetime.now(timezone.utc),
        )
        .on_conflict_do_nothing(
            index_elements=["tenant_id", "conversation_id", "policy_id", "finding_type"]
        )
        .returning(FindingCase.id)
    )
    case = db.scalar(
        select(FindingCase)
        .where(
            FindingCase.tenant_id == source["tenant_id"],
            FindingCase.conversation_id == source["conversation_id"],
            FindingCase.policy_id == source["policy_id"],
            FindingCase.finding_type == finding_type,
        )
        .with_for_update()
    )
    if case is None:
        raise RuntimeError("finding case could not be created or locked")
    return case, inserted_id is not None


def project_finding_job(db: Session, job: FindingGenerationJob) -> str:
    """Project one durable source job; caller owns the transaction and row lock."""
    source, source_error = _read_source(db, job)
    if source_error:
        return _mark_mapping_review(job, source_error)
    assert source is not None

    if source["status"] == "failed":
        job.status = "completed"
        job.processed_at = datetime.now(timezone.utc)
        return "no_finding"

    outcome = source["outcome"]
    if outcome not in ALLOWED_OUTCOMES:
        return _mark_mapping_review(
            job,
            "unknown_evaluation_outcome",
            observed_outcome=outcome if isinstance(outcome, str) else None,
        )

    result = source["result"]
    if not isinstance(result, dict) or result.get("outcome") != outcome:
        return _mark_mapping_review(job, "source_result_outcome_mismatch")
    result_reason = result.get("reason_code")
    if source["reason_code"] is not None and result_reason != source["reason_code"]:
        return _mark_mapping_review(job, "source_result_reason_mismatch")
    if outcome in {"pass", "not_applicable"}:
        job.status = "completed"
        job.processed_at = datetime.now(timezone.utc)
        job.last_error_code = None
        job.last_error_metadata = {}
        return "no_finding"

    finding_type = finding_type_for_outcome(outcome)
    assert finding_type is not None
    reason_code = source["reason_code"] if source["reason_code"] is not None else result_reason
    severity = source["severity"]
    if severity not in ALLOWED_SEVERITIES:
        return _mark_mapping_review(
            job,
            "unknown_or_missing_severity",
            observed_severity=severity if isinstance(severity, str) else None,
        )

    evidence, integrity_status, integrity_code, integrity_metadata = _verify_evidence(
        db,
        references=source["evidence"],
        tenant_id=source["tenant_id"],
        conversation_id=source["conversation_id"],
        outcome=outcome,
    )

    case, case_created = _case_for_update(db, source, finding_type)
    source_key = job.source_key
    occurrence_id = _digest_occurrence(job.source_type, source_key, finding_type)
    if job.source_type == "evaluation_run":
        evaluation_run_id, replay_id = job.evaluation_run_id, None
    else:
        evaluation_run_id, replay_id = None, job.replay_id

    inserted_occurrence = db.scalar(
        pg_insert(FindingOccurrence)
        .values(
            occurrence_id=occurrence_id,
            tenant_id=source["tenant_id"],
            case_id=case.id,
            conversation_id=source["conversation_id"],
            policy_id=source["policy_id"],
            policy_version=source["policy_version"],
            finding_contract_version=FINDING_CONTRACT_VERSION,
            finding_type=finding_type,
            outcome=outcome,
            reason_code=reason_code,
            severity=severity,
            source_type=job.source_type,
            source_key=source_key,
            evaluation_run_id=evaluation_run_id,
            replay_id=replay_id,
            evidence_references=evidence,
            evidence_integrity_status=integrity_status,
            integrity_error_code=integrity_code,
            integrity_metadata=integrity_metadata,
            created_at=source["occurred_at"],
        )
        .on_conflict_do_nothing(
            index_elements=[
                "tenant_id", "source_type", "source_key", "finding_contract_version", "finding_type"
            ]
        )
        .returning(FindingOccurrence.occurrence_id)
    )
    if inserted_occurrence is None:
        if case_created:
            db.delete(case)
            db.flush()
        job.status = "completed"
        job.processed_at = datetime.now(timezone.utc)
        job.last_error_code = None
        job.last_error_metadata = {}
        return "duplicate"

    db.flush()
    if case_created:
        db.add(FindingCaseEvent(
            tenant_id=case.tenant_id,
            case_id=case.id,
            event_type="case_created",
            actor_id="system",
            prior_status=None,
            new_status=case.status,
            event_metadata={"finding_type": finding_type},
        ))

    case.occurrence_count += 1
    case.first_seen_at = min(case.first_seen_at, source["occurred_at"])
    case.last_seen_at = max(case.last_seen_at, source["occurred_at"])
    case.version += 1
    case.updated_at = datetime.now(timezone.utc)
    db.add(FindingCaseEvent(
        tenant_id=case.tenant_id,
        case_id=case.id,
        occurrence_id=occurrence_id,
        event_type="occurrence_added",
        actor_id="system",
        prior_status=case.status,
        new_status=case.status,
        event_metadata={
            "source_type": job.source_type,
            "source_key": source_key,
            "policy_version": source["policy_version"],
            "evidence_integrity_status": integrity_status,
        },
    ))
    # Risk scoring is independently queued from the persisted finding. With no
    # explicitly configured model, finding projection remains unchanged and no
    # production score is fabricated or inferred.
    from src.risk.service import enqueue_occurrence_job

    occurrence = db.get(FindingOccurrence, occurrence_id)
    if occurrence is not None:
        enqueue_occurrence_job(db, occurrence)
    job.status = "completed"
    job.processed_at = datetime.now(timezone.utc)
    job.last_error_code = None
    job.last_error_metadata = {}
    return "created"


def project_pending_batch(
    *,
    session_factory: sessionmaker,
    batch_size: int = 25,
) -> tuple[int, int]:
    """Claim and project a bounded batch using row locks held only for DB work."""
    if batch_size < 1:
        raise ValueError("batch_size must be positive")
    completed = failed = 0
    with session_factory.begin() as db:
        jobs = db.scalars(
            select(FindingGenerationJob)
            .where(FindingGenerationJob.status == "pending")
            .order_by(FindingGenerationJob.id)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        ).all()
        for job in jobs:
            try:
                with db.begin_nested():
                    project_finding_job(db, job)
                    job.attempt_count += 1
                    db.flush()
                completed += 1
            except Exception as exc:
                job.attempt_count += 1
                job.last_error_code = "projection_failed"
                job.last_error_metadata = {"error_class": type(exc).__name__}
                if job.attempt_count >= MAX_PROJECTION_ATTEMPTS:
                    job.status = "failed"
                    job.processed_at = datetime.now(timezone.utc)
                db.flush()
                failed += 1
    return completed, failed
