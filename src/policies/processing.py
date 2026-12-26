"""PostgreSQL-bound receipt and evaluation persistence; evaluator remains pure."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select, tuple_
from sqlalchemy.orm import Session

from src.db.models import ConsumerDeadLetter, EvaluationRun, PolicyVersion, ProcessingReceipt, VoiceEvent
from src.findings.service import enqueue_evaluation_run
from src.policies.evaluator import evaluate_policy
from src.policies.registry import _definition
from src.schemas.policies import EvaluationRequest, EvidenceEvent, StructuredFact


def recoverable_mismatch_evidence():
    """Correlate to the original receipt, never the corrected delivery's metadata.

    The consumer must hold the receipt lock before using this for recovery.
    Raw stream and canonical JSON digests use different serializations.
    """
    receipt = ProcessingReceipt
    letter = ConsumerDeadLetter
    history = select(EvaluationRun.id).where(
        EvaluationRun.event_id == receipt.event_id,
    ).correlate(receipt).exists()
    return select(letter).where(
        receipt.status == "dead_lettered",
        receipt.evaluation_status == "not_started",
        receipt.error_class == "canonical_event_mismatch",
        letter.stream_message_id == receipt.first_stream_message_id,
        letter.event_id == receipt.event_id,
        letter.tenant_id == receipt.tenant_id,
        letter.conversation_id == receipt.conversation_id,
        letter.sequence_no == receipt.sequence_no,
        letter.error_class == receipt.error_class,
        letter.error_detail == receipt.error_detail,
        func.jsonb_typeof(letter.event_metadata) == "object",
        func.jsonb_exists(letter.event_metadata, "receipt_recovery").is_(False),
        receipt.payload_sha256.regexp_match("^[0-9a-f]{64}$"),
        letter.payload_sha256.regexp_match("^[0-9a-f]{64}$"),
        ~history,
    ).correlate(receipt)


def evaluate_receipt(
    db: Session,
    *,
    receipt: ProcessingReceipt,
    event: VoiceEvent,
    facts: tuple[StructuredFact, ...] = (),
    evidence_complete: bool = False,
    replay: bool = False,
) -> tuple[str, int, int, int, int]:
    """Persist evaluations for current active versions inside the caller's transaction.

    Ingestion currently supplies transcript segments only, so `facts` defaults to
    empty and evidence completeness defaults to false. A future validated fact source
    may invoke this boundary deliberately with cited facts and `replay=True`.
    """
    policy_rows = db.scalars(
        select(PolicyVersion)
        .where(
            PolicyVersion.tenant_id == event.tenant_id,
            PolicyVersion.status == "active",
        )
        .order_by(PolicyVersion.policy_id, PolicyVersion.version)
    ).all()
    if not policy_rows:
        return "no_active_policy", 0, 0, 0, 0

    event_rows = db.scalars(
        select(VoiceEvent)
        .where(
            VoiceEvent.tenant_id == event.tenant_id,
            VoiceEvent.conversation_id == event.conversation_id,
        )
        .order_by(VoiceEvent.sequence_no, VoiceEvent.event_id)
    ).all()
    evidence_events = tuple(
        EvidenceEvent(
            event_id=row.event_id,
            tenant_id=row.tenant_id,
            conversation_id=row.conversation_id,
            sequence_no=row.sequence_no,
            occurred_at=row.occurred_at,
            text=row.text,
        )
        for row in event_rows
    )
    now = datetime.now(timezone.utc)
    request = EvaluationRequest(
        tenant_id=event.tenant_id,
        conversation_id=event.conversation_id,
        events=evidence_events,
        facts=facts,
        evidence_complete=evidence_complete,
        evaluated_at=now,
    )
    statuses: list[str] = []

    # Both delivery and replay hold the event receipt FOR UPDATE through flush.
    # This also serializes the first run, when no history row exists to lock.
    existing_runs = db.scalars(
        select(EvaluationRun)
        .where(
            EvaluationRun.event_id == event.event_id,
            tuple_(EvaluationRun.policy_id, EvaluationRun.policy_version).in_(
                [(row.policy_id, row.version) for row in policy_rows]
            ),
        )
        .order_by(EvaluationRun.run_number)
    ).all()
    latest_by_policy: dict[tuple[str, int], EvaluationRun] = {}
    for run in existing_runs:
        latest_by_policy[(run.policy_id, run.policy_version)] = run

    for policy_row in policy_rows:
        existing = latest_by_policy.get((policy_row.policy_id, policy_row.version))
        if existing is not None and not replay:
            statuses.append(existing.status)
            continue
        run_number = 1 if existing is None else existing.run_number + 1
        try:
            result = evaluate_policy(_definition(policy_row), request)
        except Exception as exc:  # isolate a single invalid policy/evaluator from others
            run = EvaluationRun(
                event_id=event.event_id,
                tenant_id=event.tenant_id,
                conversation_id=event.conversation_id,
                policy_id=policy_row.policy_id,
                policy_version=policy_row.version,
                run_number=run_number,
                status="failed",
                error_class=type(exc).__name__,
                error_detail=str(exc)[:2000],
                evaluated_at=now,
            )
            db.add(run)
            db.flush()
            # Failed evaluation records remain operational failures and are not
            # scheduled for policy-finding generation.
            statuses.append("failed")
            continue

        status = "pending_evidence" if result.outcome.value == "inconclusive" else "completed"
        run = EvaluationRun(
            event_id=event.event_id,
            tenant_id=event.tenant_id,
            conversation_id=event.conversation_id,
            policy_id=policy_row.policy_id,
            policy_version=policy_row.version,
            run_number=run_number,
            status=status,
            outcome=result.outcome.value,
            reason_code=result.reason_code,
            result=result.model_dump(mode="json"),
            evaluated_at=result.evaluated_at,
        )
        db.add(run)
        db.flush()
        enqueue_evaluation_run(db, run)
        statuses.append(status)

    if "failed" in statuses:
        return (
            "processed_with_errors", len(policy_rows), statuses.count("pending_evidence"),
            statuses.count("completed"), statuses.count("failed"),
        )
    if "pending_evidence" in statuses:
        return (
            "pending_evidence", len(policy_rows), statuses.count("pending_evidence"),
            statuses.count("completed"), statuses.count("failed"),
        )
    return "processed", len(policy_rows), 0, statuses.count("completed"), statuses.count("failed")


def replay_event_evaluations(
    db: Session,
    *,
    event_id: str,
    facts: tuple[StructuredFact, ...] = (),
    evidence_complete: bool = False,
) -> int:
    """Operator/service boundary for a deliberate evaluation replay; never redelivers.

    The receipt is locked, historical evaluation rows remain immutable, and each
    replay receives a new run number for its exact policy version.
    """
    receipt = db.scalar(
        select(ProcessingReceipt)
        .where(ProcessingReceipt.event_id == event_id)
        .with_for_update()
    )
    if receipt is None:
        raise ValueError("processing receipt was not found")
    event = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == event_id))
    if event is None:
        raise ValueError("canonical event was not found")
    evaluation_status, count, _pending_count, _completed_count, _failed_count = evaluate_receipt(
        db,
        receipt=receipt,
        event=event,
        facts=facts,
        evidence_complete=evidence_complete,
        replay=True,
    )
    receipt.evaluation_status = {
        "no_active_policy": "no_active_policy",
        "processed_with_errors": "failed",
    }.get(evaluation_status, "evaluated")
    receipt.last_processed_at = datetime.now(timezone.utc)
    return count
