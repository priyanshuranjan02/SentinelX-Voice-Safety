"""Controlled, deterministic replay of authenticated facts through registered policies."""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.db.models import (
    Conversation,
    ConversationEvaluationReplay,
    ConversationEvaluationReplayFact,
    PolicyVersion,
    ProducerCredential,
    StructuredFactRecord,
    VoiceEvent,
)
from src.findings.service import enqueue_conversation_replay
from src.policies.fact_mapping import (
    MAPPING_VERSION,
    map_fact_claim,
    potential_fact_names,
)
from src.policies.registry import _definition, _lock_policy_identity
from src.schemas.events import EvidenceReference, make_evidence_reference
from src.schemas.facts import FactType, StructuredFactIn
from src.schemas.policies import EvaluationRequest, EvidenceEvent, FactName, StructuredFact
from src.schemas.replays import (
    ConversationReplayResult,
    ReplayCompleteness,
    ReplayFactAudit,
    ReplayFactDisposition,
)

TRUST_NOTE = (
    "Outcome is computed from authenticated producer claims and canonical references. "
    "Authentication identifies the submitting credential; it does not prove the claimed action occurred."
)


class ReplayInputError(ValueError):
    """Requested replay boundary or policy is invalid."""


class UnsupportedMappingVersion(ReplayInputError):
    """No deployed mapping registry supports the requested version."""


def _sha256(value: object) -> str:
    canonical = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _stored_request(row: StructuredFactRecord) -> StructuredFactIn:
    return StructuredFactIn.model_validate({
        "fact_id": row.fact_id,
        "schema_version": row.schema_version,
        "tenant_id": row.tenant_id,
        "conversation_id": row.conversation_id,
        "agent_id": row.agent_id,
        "fact_type": row.fact_type,
        "fact_payload": row.fact_payload,
        "occurred_at": row.occurred_at,
        "source_system": row.source_system,
        "source_event_id": row.source_event_id,
        "evidence_references": row.evidence_references,
    })


def _sequence_refs(row: StructuredFactRecord) -> list[int] | None:
    if not isinstance(row.evidence_references, list) or not row.evidence_references:
        return None
    try:
        return [EvidenceReference.model_validate(ref).sequence_no for ref in row.evidence_references]
    except Exception:
        return None


def _validate_credential_scope(
    row: StructuredFactRecord,
    credential: ProducerCredential | None,
) -> bool:
    if row.provenance_status != "authenticated_producer_claim" or credential is None:
        return False
    if (
        row.producer_credential_id != credential.credential_id
        or row.authenticated_tenant_id != row.tenant_id
        or row.authenticated_agent_id != row.agent_id
        or credential.tenant_id != row.tenant_id
        or credential.agent_id != row.agent_id
        or row.recorded_at < credential.created_at
    ):
        return False
    if credential.expires_at is not None and row.recorded_at >= credential.expires_at:
        return False
    if credential.revoked_at is not None and row.recorded_at > credential.revoked_at:
        return False
    return True


def _validate_fact_evidence(
    db: Session,
    fact: StructuredFactIn,
    events_by_id: dict[str, VoiceEvent],
    boundary_sequence_no: int,
) -> tuple[bool, list[VoiceEvent]]:
    references: list[VoiceEvent] = []
    for reference in fact.evidence_references:
        event = events_by_id.get(reference.event_id)
        if event is None:
            event = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == reference.event_id))
        if event is None or (
            event.tenant_id != fact.tenant_id
            or event.conversation_id != fact.conversation_id
            or event.sequence_no != reference.sequence_no
            or event.sequence_no > boundary_sequence_no
        ):
            return False, []
        try:
            expected = make_evidence_reference(
                event.event_id, event.sequence_no, event.text,
                start_byte=reference.start_byte, end_byte=reference.end_byte,
            )
        except ValueError:
            return False, []
        if expected != reference:
            return False, []
        references.append(event)

    if fact.source_event_id is not None:
        source = events_by_id.get(fact.source_event_id)
        if source is None:
            source = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == fact.source_event_id))
        if source is None or (
            source.tenant_id != fact.tenant_id
            or source.conversation_id != fact.conversation_id
            or source.agent_id != fact.agent_id
            or source.sequence_no > boundary_sequence_no
        ):
            return False, []
    return True, references


def _json_reference(reference: EvidenceReference) -> dict:
    return reference.model_dump(mode="json")


def _stored_response(
    row: ConversationEvaluationReplay,
    fact_rows: list[ConversationEvaluationReplayFact],
    *,
    status: str,
) -> ConversationReplayResult:
    wrapped = row.result
    return ConversationReplayResult(
        replay_id=row.replay_id,
        status=status,
        tenant_id=row.tenant_id,
        conversation_id=row.conversation_id,
        policy_id=row.policy_id,
        policy_version=row.policy_version,
        mapping_version=row.mapping_version,
        boundary_sequence_no=row.boundary_sequence_no,
        boundary_event_id=row.boundary_event_id,
        input_facts_fingerprint=row.input_facts_fingerprint,
        evidence_fingerprint=row.evidence_fingerprint,
        completeness_status=row.completeness_status,
        facts_considered=len(fact_rows),
        facts_eligible=sum(item.eligibility == "eligible" for item in fact_rows),
        facts_excluded=sum(item.eligibility == "excluded" for item in fact_rows),
        facts_rejected=sum(item.eligibility == "rejected" for item in fact_rows),
        mapping_audit=tuple(ReplayFactAudit(
            fact_id=item.fact_id,
            eligibility=item.eligibility,
            reason_code=item.reason_code,
            mapped_fact_names=tuple(item.mapped_fact_names or ()),
        ) for item in fact_rows),
        evaluation=wrapped["evaluation"],
        trust_note=wrapped["trust_note"],
        completeness_note=wrapped["completeness_note"],
        created_at=row.created_at,
    )


def replay_conversation_policy(
    db: Session,
    *,
    tenant_id: str,
    conversation_id: str,
    policy_id: str,
    policy_version: int,
    boundary_sequence_no: int,
    boundary_event_id: str,
    mapping_version: int = MAPPING_VERSION,
) -> ConversationReplayResult:
    """Evaluate one exact policy version against a validated, explicit DB snapshot.

    The caller owns no transaction: this service commits the replay and input links
    atomically. No public route is provided; invoke through the trusted operator CLI.
    """
    tenant_id, conversation_id = tenant_id.strip(), conversation_id.strip()
    policy_id, boundary_event_id = policy_id.strip(), boundary_event_id.strip()
    if not all((tenant_id, conversation_id, policy_id, boundary_event_id)):
        raise ReplayInputError("tenant, conversation, policy, and boundary event IDs are required")
    if mapping_version != MAPPING_VERSION:
        raise UnsupportedMappingVersion("requested fact mapping version is not supported")
    if policy_version < 1 or boundary_sequence_no < 0:
        raise ReplayInputError("policy version and sequence boundary are out of range")

    try:
        with db.begin():
            conversation = db.scalar(
                select(Conversation).where(
                    Conversation.tenant_id == tenant_id,
                    Conversation.conversation_id == conversation_id,
                ).with_for_update()
            )
            if conversation is None:
                raise ReplayInputError("conversation was not found")

            # Serialize with draft activation/retirement using the registry's
            # transaction lock. A row lock here would require UPDATE on this
            # immutable policy table from the runtime role.
            _lock_policy_identity(db, tenant_id, policy_id)
            policy_row = db.scalar(
                select(PolicyVersion).where(
                    PolicyVersion.tenant_id == tenant_id,
                    PolicyVersion.policy_id == policy_id,
                    PolicyVersion.version == policy_version,
                )
            )
            if policy_row is None:
                raise ReplayInputError("policy version was not found for this tenant")
            if policy_row.status not in ("active", "retired"):
                raise ReplayInputError("only active or retired policy versions can be replayed")

            all_events = db.scalars(
                select(VoiceEvent).where(
                    VoiceEvent.tenant_id == tenant_id,
                    VoiceEvent.conversation_id == conversation_id,
                ).order_by(VoiceEvent.sequence_no, VoiceEvent.event_id)
            ).all()
            events_by_id = {event.event_id: event for event in all_events}
            boundary = events_by_id.get(boundary_event_id)
            if boundary is None or boundary.sequence_no != boundary_sequence_no:
                raise ReplayInputError("boundary event ID does not match the requested canonical sequence")
            snapshot_events = [event for event in all_events if event.sequence_no <= boundary_sequence_no]
            if not snapshot_events or snapshot_events[-1].event_id != boundary_event_id:
                raise ReplayInputError("boundary event is not the final canonical event at that sequence")
            sequences = [event.sequence_no for event in snapshot_events]
            has_gaps = any(right - left > 1 for left, right in zip(sequences, sequences[1:]))
            rows = db.scalars(
                select(StructuredFactRecord).where(
                    StructuredFactRecord.tenant_id == tenant_id,
                    StructuredFactRecord.conversation_id == conversation_id,
                ).order_by(StructuredFactRecord.fact_id)
            ).all()
            candidates: list[StructuredFactRecord] = []
            for row in rows:
                referenced_sequences = _sequence_refs(row)
                if referenced_sequences is not None and all(
                    sequence_no > boundary_sequence_no for sequence_no in referenced_sequences
                ):
                    continue
                if referenced_sequences is not None and any(
                    sequence_no > boundary_sequence_no for sequence_no in referenced_sequences
                ):
                    continue
                if row.source_event_id is not None:
                    source = events_by_id.get(row.source_event_id)
                    if source is not None and source.sequence_no > boundary_sequence_no:
                        continue
                candidates.append(row)

            credential_ids = {
                row.producer_credential_id for row in candidates if row.producer_credential_id
            }
            credential_rows = db.scalars(
                select(ProducerCredential).where(ProducerCredential.credential_id.in_(credential_ids))
            ).all() if credential_ids else []
            credentials = {row.credential_id: row for row in credential_rows}
            policy_definition = _definition(policy_row)
            required_names = frozenset(policy_definition.required_facts)
            audit: list[ReplayFactAudit] = []
            validated: dict[str, tuple[StructuredFactIn, list[VoiceEvent]]] = {}
            blockers: list[str] = []

            for row in candidates:
                try:
                    fact = _stored_request(row)
                except Exception:
                    relevant = bool(potential_fact_names(row.fact_type, row.fact_payload) & required_names)
                    audit.append(ReplayFactAudit(
                        fact_id=row.fact_id, eligibility="rejected",
                        reason_code="invalid_fact_schema", mapped_fact_names=(),
                    ))
                    if relevant:
                        blockers.append("invalid_fact_schema")
                    continue

                targets = potential_fact_names(row.fact_type, row.fact_payload)
                relevant = bool(targets & required_names)
                if not _validate_credential_scope(row, credentials.get(row.producer_credential_id)):
                    audit.append(ReplayFactAudit(
                        fact_id=row.fact_id, eligibility="excluded",
                        reason_code="unverified_or_inconsistent_provenance", mapped_fact_names=(),
                    ))
                    if relevant:
                        blockers.append("unverified_or_inconsistent_provenance")
                    continue
                if row.agent_id not in {event.agent_id for event in all_events}:
                    audit.append(ReplayFactAudit(
                        fact_id=row.fact_id, eligibility="rejected",
                        reason_code="agent_not_associated", mapped_fact_names=(),
                    ))
                    if relevant:
                        blockers.append("agent_not_associated")
                    continue
                valid_evidence, evidence_events = _validate_fact_evidence(
                    db, fact, events_by_id, boundary_sequence_no
                )
                if not valid_evidence:
                    audit.append(ReplayFactAudit(
                        fact_id=row.fact_id, eligibility="rejected",
                        reason_code="evidence_integrity_failure", mapped_fact_names=(),
                    ))
                    if relevant:
                        blockers.append("evidence_integrity_failure")
                    continue
                validated[row.fact_id] = (fact, evidence_events)

            trigger_fact_ids = frozenset(
                fact_id for fact_id, (fact, _events) in validated.items()
                if fact.fact_type == FactType.HUMAN_ESCALATION_TRIGGERED
                and FactName.ESCALATION_TRIGGERED in required_names
                and any(
                    event.occurred_at == fact.occurred_at
                    for event in _events
                )
            )
            evaluator_facts: list[StructuredFact] = []
            for fact_id, (fact, evidence_events) in validated.items():
                eligible_anchors = [
                    (reference, event)
                    for reference, event in zip(fact.evidence_references, evidence_events, strict=True)
                    if event.occurred_at == fact.occurred_at
                ]
                if not eligible_anchors:
                    relevant = bool(potential_fact_names(fact.fact_type.value, fact.fact_payload) & required_names)
                    audit.append(ReplayFactAudit(
                        fact_id=fact_id, eligibility="rejected",
                        reason_code="fact_time_does_not_match_evidence", mapped_fact_names=(),
                    ))
                    if relevant:
                        blockers.append("fact_time_does_not_match_evidence")
                    continue
                anchor, anchor_event = min(
                    eligible_anchors,
                    key=lambda pair: (pair[1].sequence_no, pair[1].event_id),
                )
                mapped = map_fact_claim(
                    fact,
                    anchor,
                    eligible_trigger_fact_ids=trigger_fact_ids,
                    required_policy_facts=required_names,
                )
                if not mapped.facts:
                    disposition = "rejected" if mapped.reason_code == "linked_trigger_not_eligible" else "excluded"
                    audit.append(ReplayFactAudit(
                        fact_id=fact_id,
                        eligibility=disposition,
                        reason_code=mapped.reason_code,
                        mapped_fact_names=(),
                    ))
                    if mapped.relevant_to_policy:
                        blockers.append(mapped.reason_code or "unmapped_relevant_fact")
                    continue
                evaluator_facts.extend(mapped.facts)
                audit.append(ReplayFactAudit(
                    fact_id=fact_id,
                    eligibility="eligible",
                    mapped_fact_names=tuple(item.name for item in mapped.facts),
                ))

            audit.sort(key=lambda item: item.fact_id)
            audit_by_id = {item.fact_id: item for item in audit}
            fact_fingerprint = _sha256([
                {
                    "fact_id": row.fact_id,
                    "content_sha256": row.content_sha256,
                    "provenance_status": row.provenance_status,
                    "producer_credential_id": row.producer_credential_id,
                    "eligibility": audit_by_id[row.fact_id].eligibility.value,
                    "reason_code": audit_by_id[row.fact_id].reason_code,
                }
                for row in candidates
            ])
            evidence_fingerprint = _sha256([
                {
                    "event_id": event.event_id,
                    "sequence_no": event.sequence_no,
                    "occurred_at": event.occurred_at.astimezone(timezone.utc).isoformat(),
                    "text_sha256": hashlib.sha256(event.text.encode("utf-8")).hexdigest(),
                }
                for event in snapshot_events
            ])
            if has_gaps:
                completeness = ReplayCompleteness.SEQUENCE_GAP
            elif not candidates:
                completeness = ReplayCompleteness.NO_FACTS
            elif blockers:
                completeness = ReplayCompleteness.INCOMPLETE_EVIDENCE
            elif not evaluator_facts:
                completeness = ReplayCompleteness.UNKNOWN
            elif policy_definition.rule_key.value == "recording_requires_prior_consent":
                # No current canonical fact type represents recording_started; do not
                # let consent alone turn the existing recording policy into a pass.
                completeness = ReplayCompleteness.MAPPING_INCOMPLETE
            else:
                completeness = ReplayCompleteness.COMPLETE_RELATIVE_TO_BOUNDARY

            completeness_note = (
                "Completeness is limited to canonical events and authenticated fact rows visible at the "
                "explicit sequence boundary. It does not assert conversation completion, future fact arrival, "
                "or truth of producer claims. Later evidence requires a distinct replay."
            )
            evaluation_request = EvaluationRequest(
                tenant_id=tenant_id,
                conversation_id=conversation_id,
                events=tuple(EvidenceEvent(
                    event_id=event.event_id,
                    tenant_id=event.tenant_id,
                    conversation_id=event.conversation_id,
                    sequence_no=event.sequence_no,
                    occurred_at=event.occurred_at,
                    text=event.text,
                ) for event in snapshot_events),
                facts=tuple(evaluator_facts),
                evidence_complete=completeness == ReplayCompleteness.COMPLETE_RELATIVE_TO_BOUNDARY,
                has_sequence_gaps=has_gaps,
                evaluated_at=datetime.now(timezone.utc),
            )
            replay_id = _sha256({
                "tenant_id": tenant_id,
                "conversation_id": conversation_id,
                "policy_id": policy_id,
                "policy_version": policy_version,
                "mapping_version": mapping_version,
                "input_facts_fingerprint": fact_fingerprint,
                "evidence_fingerprint": evidence_fingerprint,
                "boundary_sequence_no": boundary_sequence_no,
                "boundary_event_id": boundary_event_id,
            })

            existing = db.get(ConversationEvaluationReplay, replay_id)
            if existing is not None:
                links = db.scalars(
                    select(ConversationEvaluationReplayFact)
                    .where(ConversationEvaluationReplayFact.replay_id == replay_id)
                    .order_by(ConversationEvaluationReplayFact.fact_id)
                ).all()
                response = _stored_response(existing, links, status="duplicate")
            else:
                # Call the existing deterministic policy service; mapping and
                # persistence stay outside the evaluator itself. This happens only
                # for a new replay identity, so an idempotent retry does no evaluation.
                from src.policies.service import evaluate_historical_policy

                evaluation = evaluate_historical_policy(
                    db,
                    tenant_id=tenant_id,
                    policy_id=policy_id,
                    version=policy_version,
                    request=evaluation_request,
                )
                trust_note = TRUST_NOTE
                result_payload = {
                    "evaluation": evaluation.model_dump(mode="json"),
                    "trust_note": trust_note,
                    "completeness_note": completeness_note,
                }
                replay_row = ConversationEvaluationReplay(
                    replay_id=replay_id,
                    tenant_id=tenant_id,
                    conversation_id=conversation_id,
                    policy_id=policy_id,
                    policy_version=policy_version,
                    mapping_version=mapping_version,
                    input_facts_fingerprint=fact_fingerprint,
                    evidence_fingerprint=evidence_fingerprint,
                    boundary_sequence_no=boundary_sequence_no,
                    boundary_event_id=boundary_event_id,
                    completeness_status=completeness.value,
                    outcome=evaluation.outcome.value,
                    mapping_audit=[item.model_dump(mode="json") for item in audit],
                    result=result_payload,
                )
                db.add(replay_row)
                db.flush()
                enqueue_conversation_replay(db, replay_row)
                for item in audit:
                    db.add(ConversationEvaluationReplayFact(
                        replay_id=replay_id,
                        fact_id=item.fact_id,
                        eligibility=item.eligibility.value,
                        reason_code=item.reason_code,
                        mapped_fact_names=[name.value for name in item.mapped_fact_names],
                    ))
                response = ConversationReplayResult(
                    replay_id=replay_id,
                    status="accepted",
                    tenant_id=tenant_id,
                    conversation_id=conversation_id,
                    policy_id=policy_id,
                    policy_version=policy_version,
                    mapping_version=mapping_version,
                    boundary_sequence_no=boundary_sequence_no,
                    boundary_event_id=boundary_event_id,
                    input_facts_fingerprint=fact_fingerprint,
                    evidence_fingerprint=evidence_fingerprint,
                    completeness_status=completeness,
                    facts_considered=len(audit),
                    facts_eligible=sum(item.eligibility == ReplayFactDisposition.ELIGIBLE for item in audit),
                    facts_excluded=sum(item.eligibility == ReplayFactDisposition.EXCLUDED for item in audit),
                    facts_rejected=sum(item.eligibility == ReplayFactDisposition.REJECTED for item in audit),
                    mapping_audit=tuple(audit),
                    evaluation=evaluation,
                    trust_note=trust_note,
                    completeness_note=completeness_note,
                    created_at=replay_row.created_at or datetime.now(timezone.utc),
                )
        return response
    except Exception:
        db.rollback()
        raise


def main() -> None:
    """Operator-controlled replay CLI; no HTTP replay endpoint is exposed."""
    parser = argparse.ArgumentParser(description="Replay authenticated facts through one exact policy version")
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--conversation-id", required=True)
    parser.add_argument("--policy-id", required=True)
    parser.add_argument("--policy-version", required=True, type=int)
    parser.add_argument("--boundary-sequence-no", required=True, type=int)
    parser.add_argument("--boundary-event-id", required=True)
    parser.add_argument("--mapping-version", type=int, default=MAPPING_VERSION)
    args = parser.parse_args()

    from src.db.session import SessionLocal

    try:
        with SessionLocal() as db:
            result = replay_conversation_policy(
                db,
                tenant_id=args.tenant_id,
                conversation_id=args.conversation_id,
                policy_id=args.policy_id,
                policy_version=args.policy_version,
                boundary_sequence_no=args.boundary_sequence_no,
                boundary_event_id=args.boundary_event_id,
                mapping_version=args.mapping_version,
            )
        print(result.model_dump_json(indent=2))
    except (ReplayInputError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
