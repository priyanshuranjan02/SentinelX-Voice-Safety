"""Persistence and consistency checks for producer-submitted structured facts."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from src.db.models import Conversation, StructuredFactRecord, VoiceEvent
from src.facts.credentials import (
    ProducerPrincipal,
    ProducerAuthorizationError,
    authenticate_producer,
    pepper_bytes,
)
from src.schemas.events import make_evidence_reference
from src.schemas.facts import FactIngestionResult, StructuredFactIn


class FactNotFound(Exception):
    """Referenced conversation does not exist."""


class FactConsistencyError(Exception):
    """Fact metadata or evidence does not match canonical records."""


class FactConflictError(Exception):
    """A globally unique fact ID was reused with different content."""


def _canonical_hash(payload: StructuredFactIn, credential_id: str) -> str:
    canonical = {
        "fact": payload.model_dump(mode="json"),
        "authenticated_provenance": {
            "status": "authenticated_producer_claim",
            "producer_credential_id": credential_id,
            "tenant_id": payload.tenant_id,
            "agent_id": payload.agent_id,
        },
    }
    encoded = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _lock_fact_id(db: Session, fact_id: str) -> None:
    """Serialize idempotency checks without UPDATE rights on append-only facts."""
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:fact_key, 0))"),
        {"fact_key": f"sentinelx:structured-fact:{fact_id}"},
    )


def _check_canonical_consistency(db: Session, payload: StructuredFactIn) -> None:
    conversation = db.scalar(
        select(Conversation).where(
            Conversation.tenant_id == payload.tenant_id,
            Conversation.conversation_id == payload.conversation_id,
        ).with_for_update(read=True)
    )
    if conversation is None:
        raise FactNotFound("conversation does not exist")

    # There is no separate Agent registry; the credential authorizes the submitted
    # agent and canonical transcript data independently confirms its association.
    association = db.scalar(
        select(VoiceEvent.id).where(
            VoiceEvent.tenant_id == payload.tenant_id,
            VoiceEvent.conversation_id == payload.conversation_id,
            VoiceEvent.agent_id == payload.agent_id,
        ).limit(1)
    )
    if association is None:
        raise FactConsistencyError("agent is not associated with this conversation")

    if payload.source_event_id is not None:
        source = db.scalar(
            select(VoiceEvent).where(VoiceEvent.event_id == payload.source_event_id)
        )
        if source is None or (
            source.tenant_id != payload.tenant_id
            or source.conversation_id != payload.conversation_id
            or source.agent_id != payload.agent_id
        ):
            raise FactConsistencyError("source_event_id does not match fact ownership")

    for ref in payload.evidence_references:
        event = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == ref.event_id))
        if event is None or (
            event.tenant_id != payload.tenant_id
            or event.conversation_id != payload.conversation_id
            or event.sequence_no != ref.sequence_no
        ):
            raise FactConsistencyError("evidence reference does not match fact ownership")
        try:
            expected = make_evidence_reference(
                event.event_id,
                event.sequence_no,
                event.text,
                start_byte=ref.start_byte,
                end_byte=ref.end_byte,
            )
        except ValueError as exc:
            raise FactConsistencyError("evidence offsets are invalid for the transcript") from exc
        if expected != ref:
            raise FactConsistencyError("evidence content hash does not match the transcript")


def _persist_authenticated_fact(
    db: Session,
    payload: StructuredFactIn,
    principal: ProducerPrincipal,
    *,
    after_authorization: Callable[[ProducerPrincipal], None] | None = None,
) -> FactIngestionResult:
    """Authorize and persist a fact for a producer authenticated by the caller.

    The caller must invoke this function inside the transaction that authenticated
    ``principal`` so credential revocation and fact persistence remain serialized.
    """
    if payload.tenant_id != principal.tenant_id or payload.agent_id != principal.agent_id:
        raise ProducerAuthorizationError
    if after_authorization is not None:
        after_authorization(principal)

    digest = _canonical_hash(payload, principal.credential_id)
    _lock_fact_id(db, payload.fact_id)
    existing = db.scalar(
        select(StructuredFactRecord).where(
            StructuredFactRecord.fact_id == payload.fact_id
        )
    )
    if existing is not None:
        if existing.content_sha256 != digest:
            raise FactConflictError("fact_id already exists with different content")
        return FactIngestionResult(
            fact_id=existing.fact_id,
            status="duplicate",
            recorded_at=existing.recorded_at,
            provenance_status=existing.provenance_status,
        )

    _check_canonical_consistency(db, payload)
    record_values = {
        **payload.model_dump(exclude={"evidence_references"}),
        "evidence_references": [ref.model_dump(mode="json") for ref in payload.evidence_references],
        "content_sha256": digest,
        "provenance_status": "authenticated_producer_claim",
        "producer_credential_id": principal.credential_id,
        "authenticated_tenant_id": principal.tenant_id,
        "authenticated_agent_id": principal.agent_id,
        "recorded_at": datetime.now(timezone.utc),
    }
    result = db.execute(
        pg_insert(StructuredFactRecord)
        .values(**record_values)
        .on_conflict_do_nothing(index_elements=["fact_id"])
        .returning(StructuredFactRecord.fact_id, StructuredFactRecord.recorded_at)
    ).one_or_none()
    if result is None:
        existing = db.scalar(
            select(StructuredFactRecord).where(
                StructuredFactRecord.fact_id == payload.fact_id
            )
        )
        if existing is None:
            raise RuntimeError("fact conflict row disappeared")
        if existing.content_sha256 != digest:
            raise FactConflictError("fact_id already exists with different content")
        return FactIngestionResult(
            fact_id=existing.fact_id,
            status="duplicate",
            recorded_at=existing.recorded_at,
            provenance_status=existing.provenance_status,
        )
    return FactIngestionResult(
        fact_id=result.fact_id,
        status="accepted",
        recorded_at=result.recorded_at,
        provenance_status="authenticated_producer_claim",
    )


def ingest_fact(
    db: Session,
    payload: StructuredFactIn,
    authorization: str | None,
    *,
    pepper: bytes | None = None,
    after_authorization: Callable[[ProducerPrincipal], None] | None = None,
) -> FactIngestionResult:
    """Authenticate, authorize, validate, and persist in one transaction."""
    try:
        with db.begin():
            principal = authenticate_producer(
                db, authorization, pepper=pepper if pepper is not None else pepper_bytes()
            )
            response = _persist_authenticated_fact(
                db, payload, principal, after_authorization=after_authorization
            )
        return response
    except Exception:
        db.rollback()
        raise
