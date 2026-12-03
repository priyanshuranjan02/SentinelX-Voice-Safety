from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from src.db.models import OutboxRecord, VoiceEvent
from src.db.session import get_db
from src.schemas.events import EventAccepted, VoiceEventIn

router = APIRouter(prefix="/events", tags=["events"])


@router.post("", response_model=EventAccepted, status_code=202)
def ingest_event(payload: VoiceEventIn, db: Session = Depends(get_db)):
    existing = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == payload.event_id))
    if existing:
        return EventAccepted(event_id=payload.event_id, status="duplicate", queued=True)

    event_data = payload.model_dump(mode="json")
    event = VoiceEvent(**payload.model_dump())
    outbox = OutboxRecord(event_id=payload.event_id, payload=event_data)

    db.add(event)
    db.add(outbox)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        # A concurrent request may have inserted the same event ID.
        existing = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == payload.event_id))
        if existing:
            return EventAccepted(event_id=payload.event_id, status="duplicate", queued=True)
        raise HTTPException(status_code=409, detail="Event could not be accepted")

    return EventAccepted(event_id=payload.event_id, status="accepted", queued=True)
