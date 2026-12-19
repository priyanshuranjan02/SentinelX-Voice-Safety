from datetime import datetime, timezone

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from redis.exceptions import RedisError
from sqlalchemy import case, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from sqlalchemy.dialects.postgresql import insert as pg_insert

from src.db.models import Conversation, OutboxRecord, VoiceEvent
from src.db.session import get_db
from src.api.rate_limit import (
    RateLimitExceeded,
    RateLimitUnavailable,
    consume_limit,
)
from src.core.config import settings
from src.facts.credentials import (
    CredentialConfigurationError,
    ProducerAuthenticationError,
    ProducerAuthorizationError,
    authenticate_producer,
)
from src.schemas.events import CanonicalVoiceEvent, EventAccepted, VoiceEventIn

router = APIRouter(prefix="/events", tags=["events"])


@router.post("", response_model=EventAccepted, status_code=202)
def ingest_event(
    payload: VoiceEventIn,
    request: Request,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    """Accept a transcript only for the tenant/agent bound to its producer token."""
    try:
        redis_client = request.app.state.redis_client
        # The socket peer is used directly; forwarded headers are deliberately not
        # trusted here because no trusted-proxy configuration exists yet.
        peer = request.client.host if request.client is not None else "unknown"
        try:
            consume_limit(
                redis_client,
                namespace="event-ip-minute",
                identity=peer,
                limit=settings.event_ingest_ip_requests_per_minute,
            )
        except RateLimitExceeded:
            raise
        except RateLimitUnavailable as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Ingestion is temporarily unavailable",
            ) from exc
        producer = authenticate_producer(db, authorization)
        if producer.tenant_id != payload.tenant_id or producer.agent_id != payload.agent_id:
            raise ProducerAuthorizationError
        try:
            consume_limit(
                redis_client,
                namespace="event-credential-minute",
                identity=producer.credential_id,
                limit=settings.event_ingest_credential_requests_per_minute,
            )
        except RateLimitExceeded:
            raise
        except RateLimitUnavailable as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Ingestion is temporarily unavailable",
            ) from exc
    except ProducerAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid producer credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except ProducerAuthorizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Producer is not authorized for the requested tenant and agent",
        ) from exc
    except CredentialConfigurationError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Producer authentication is unavailable",
        ) from exc
    except RateLimitExceeded as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Ingestion rate limit exceeded",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except (RedisError, OSError, AttributeError) as exc:
        # Do not accept writes without the configured abuse-control dependency.
        raise HTTPException(status_code=503, detail="Ingestion is temporarily unavailable") from exc

    return _persist_event(payload, db)


def _persist_event(payload: VoiceEventIn, db: Session) -> EventAccepted:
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
        conversation_status = "incomplete" if maximum - minimum + 1 != count else "active"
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
                    else_=conversation_status,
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
