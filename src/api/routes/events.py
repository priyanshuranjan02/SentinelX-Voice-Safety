from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.dialects.postgresql import insert as pg_insert

from src.db.models import Conversation, OutboxRecord, VoiceEvent
from src.db.session import get_db
from src.schemas.events import CanonicalVoiceEvent, EventAccepted, VoiceEventIn

router = APIRouter(prefix="/events", tags=["events"])


@router.post("", response_model=EventAccepted, status_code=202)
def ingest_event(payload: VoiceEventIn, db: Session = Depends(get_db)):
    existing = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == payload.event_id))
    if existing:
        return _resolve_duplicate(existing, payload)

    canonical = CanonicalVoiceEvent.model_validate(
        {**payload.model_dump(), "received_at": datetime.now(timezone.utc)}
    )
    event_data = canonical.model_dump(mode="json")
    event = VoiceEvent(**canonical.model_dump())
    outbox = OutboxRecord(event_id=payload.event_id, payload=event_data)

    try:
        # Serialize updates to a conversation before inserting its segment. This makes
        # the stored gap state correct even when different sequence numbers race.
        db.execute(
            pg_insert(Conversation)
            .values(
                tenant_id=payload.tenant_id,
                conversation_id=payload.conversation_id,
                status="active",
                first_sequence_no=payload.sequence_no,
                last_sequence_no=payload.sequence_no,
            )
            .on_conflict_do_nothing(index_elements=["tenant_id", "conversation_id"])
        )
        db.scalar(
            select(Conversation)
            .where(
                Conversation.tenant_id == payload.tenant_id,
                Conversation.conversation_id == payload.conversation_id,
            )
            .with_for_update()
        )
        # A competing request can have committed the same globally unique event ID
        # while this request waited for the conversation lock.
        existing = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == payload.event_id))
        if existing:
            db.rollback()
            return _resolve_duplicate(existing, payload)

        db.add(event)
        db.add(outbox)
        db.flush()
        minimum, maximum, count = db.execute(
            select(
                func.min(VoiceEvent.sequence_no),
                func.max(VoiceEvent.sequence_no),
                func.count(VoiceEvent.id),
            ).where(
                VoiceEvent.tenant_id == payload.tenant_id,
                VoiceEvent.conversation_id == payload.conversation_id,
            )
        ).one()
        status = "incomplete" if maximum - minimum + 1 != count else "active"
        # A completed state is reserved for an explicit lifecycle signal, which this
        # API version does not accept; transcript segments never set it.
        db.execute(
            update(Conversation)
            .where(
                Conversation.tenant_id == payload.tenant_id,
                Conversation.conversation_id == payload.conversation_id,
            )
            .values(
                status=case(
                    (Conversation.status == "completed", "completed"),
                    else_=status,
                ),
                first_sequence_no=minimum,
                last_sequence_no=maximum,
                updated_at=datetime.now(timezone.utc),
            )
        )
        db.commit()
    except IntegrityError:
        db.rollback()
        # A concurrent request may have inserted the same event ID.
        existing = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == payload.event_id))
        if existing:
            return _resolve_duplicate(existing, payload)
        raise HTTPException(status_code=409, detail="Event could not be accepted")

    return EventAccepted(event_id=payload.event_id, status="accepted", queued=True)


def _resolve_duplicate(existing: VoiceEvent, payload: VoiceEventIn) -> EventAccepted:
    if VoiceEventIn.model_validate({
        "event_id": existing.event_id,
        "schema_version": existing.schema_version,
        "event_type": existing.event_type,
        "tenant_id": existing.tenant_id,
        "conversation_id": existing.conversation_id,
        "agent_id": existing.agent_id,
        "sequence_no": existing.sequence_no,
        "speaker": existing.speaker,
        "text": existing.text,
        "occurred_at": existing.occurred_at,
    }).model_dump(mode="json") != payload.model_dump(mode="json"):
        raise HTTPException(status_code=409, detail="event_id already exists with a different payload")
    return EventAccepted(event_id=payload.event_id, status="duplicate", queued=True)
