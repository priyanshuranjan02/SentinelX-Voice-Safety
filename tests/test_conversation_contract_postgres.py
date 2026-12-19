"""PostgreSQL contract tests; require a separately configured disposable database."""

import os
import uuid
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi import HTTPException
from sqlalchemy import create_engine, func, select, text
from sqlalchemy.orm import sessionmaker

from src.core.config import settings
from src.db.base import Base
from src.api.routes.events import _persist_event
from src.db.models import Conversation, OutboxRecord, VoiceEvent
from src.schemas.events import VoiceEventIn
from postgres_test_support import install_test_search_path, validate_test_database_url

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
ALLOW_NONDISPOSABLE_TEST_DATABASE = os.getenv("ALLOW_NONDISPOSABLE_TEST_DATABASE") == "1"
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="requires an explicit disposable PostgreSQL database via TEST_DATABASE_URL",
)


@pytest.fixture
def contract_db():
    url = validate_test_database_url(
        TEST_DATABASE_URL,
        settings.database_url,
        allow_nondisposable=ALLOW_NONDISPOSABLE_TEST_DATABASE,
        required_database="sentinelx_test",
    )
    admin_engine = create_engine(url, connect_args={"connect_timeout": 5})
    schema = f"sentinelx_contract_{uuid.uuid4().hex}"
    test_engine = None
    created = False
    try:
        with admin_engine.begin() as connection:
            connection.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        test_engine = create_engine(
            url,
            pool_size=4,
            max_overflow=0,
            pool_timeout=5,
            connect_args={
                "connect_timeout": 5,
                "options": "-c statement_timeout=15000 -c lock_timeout=5000",
            },
        )
        install_test_search_path(test_engine, schema)
        Base.metadata.create_all(test_engine)
        sessions = sessionmaker(bind=test_engine, autoflush=False, autocommit=False)
        yield sessions
    finally:
        if test_engine is not None:
            test_engine.dispose()
        if created:
            with admin_engine.begin() as connection:
                connection.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin_engine.dispose()


def payload(sequence_no, event_id=None, *, conversation_id="conversation-contract", text_value=None):
    return VoiceEventIn(
        event_id=event_id or f"event-{sequence_no}-{uuid.uuid4().hex}",
        tenant_id="tenant-contract",
        conversation_id=conversation_id,
        agent_id="agent-1",
        sequence_no=sequence_no,
        speaker="agent",
        text=text_value if text_value is not None else f"segment {sequence_no}",
        occurred_at="2026-12-03T12:00:00Z",
    )


def ingest(sessions, event):
    with sessions() as db:
        return _persist_event(event, db)


def concurrent_ingest(sessions, events):
    """Use separate DB sessions with bounded barrier and future waits."""
    barrier = Barrier(len(events))

    def worker(event):
        barrier.wait(timeout=10)
        try:
            return ingest(sessions, event).status
        except HTTPException as exc:
            return f"http-{exc.status_code}"

    with ThreadPoolExecutor(max_workers=len(events)) as pool:
        futures = [pool.submit(worker, event) for event in events]
        return [future.result(timeout=20) for future in futures]


def counts(sessions):
    with sessions() as db:
        return (
            db.scalar(select(func.count()).select_from(VoiceEvent)),
            db.scalar(select(func.count()).select_from(OutboxRecord)),
        )


def test_gaps_out_of_order_and_late_events_update_conversation_state(contract_db):
    sessions = contract_db
    assert ingest(sessions, payload(4)).status == "accepted"
    assert ingest(sessions, payload(6)).status == "accepted"
    assert ingest(sessions, payload(5)).status == "accepted"
    with sessions() as db:
        conversation = db.scalar(select(Conversation))
        assert conversation.status == "active"
        assert conversation.first_sequence_no == 4
        assert conversation.last_sequence_no == 6
        assert conversation.status != "completed"


def test_internal_sequence_gap_is_incomplete_until_late_event_arrives(contract_db):
    sessions = contract_db
    ingest(sessions, payload(2))
    ingest(sessions, payload(0))  # Out of order; sequence 1 is now visibly missing.
    with sessions() as db:
        assert db.scalar(select(Conversation)).status == "incomplete"

    ingest(sessions, payload(1))
    with sessions() as db:
        assert db.scalar(select(Conversation)).status == "active"


def test_duplicate_sequence_conflict_does_not_change_conversation(contract_db):
    sessions = contract_db
    ingest(sessions, payload(1, "first"))
    with pytest.raises(HTTPException) as error:
        ingest(sessions, payload(1, "second"))
    assert error.value.status_code == 409
    with sessions() as db:
        conversation = db.scalar(select(Conversation))
        assert conversation.status == "active"
        assert conversation.first_sequence_no == conversation.last_sequence_no == 1


def test_concurrent_different_sequences_serialize_projection_with_out_of_order_arrival(contract_db):
    sessions = contract_db
    ingest(sessions, payload(6))
    results = concurrent_ingest(sessions, [payload(4), payload(7)])
    assert results == ["accepted", "accepted"]
    assert counts(sessions) == (3, 3)
    with sessions() as db:
        conversation = db.scalar(select(Conversation))
        assert (conversation.first_sequence_no, conversation.last_sequence_no) == (4, 7)
        assert conversation.status == "incomplete"  # Sequence 5 is absent.


def test_concurrent_identical_event_id_is_idempotent(contract_db):
    sessions = contract_db
    same_event = payload(1, "same-global-id")
    results = sorted(concurrent_ingest(sessions, [same_event, same_event]))
    assert results == ["accepted", "duplicate"]
    assert counts(sessions) == (1, 1)
    with sessions() as db:
        conversation = db.scalar(select(Conversation))
        assert conversation.status == "active"
        assert conversation.first_sequence_no == conversation.last_sequence_no == 1


def test_concurrent_conflicting_global_event_id_has_one_winner(contract_db):
    sessions = contract_db
    first = payload(2, "conflicting-global-id", conversation_id="conversation-a", text_value="first")
    second = payload(8, "conflicting-global-id", conversation_id="conversation-b", text_value="second")
    results = sorted(concurrent_ingest(sessions, [first, second]))
    assert results in (["accepted", "http-409"], ["http-409", "accepted"])
    assert counts(sessions) == (1, 1)
    with sessions() as db:
        stored = db.scalar(select(VoiceEvent).where(VoiceEvent.event_id == "conflicting-global-id"))
        conversations = db.scalars(select(Conversation)).all()
        assert stored is not None
        assert len(conversations) == 1
        assert conversations[0].conversation_id in {"conversation-a", "conversation-b"}
        assert conversations[0].last_sequence_no == stored.sequence_no


def test_multiple_gaps_resolve_independently(contract_db):
    sessions = contract_db
    for sequence in (4, 6, 8):
        ingest(sessions, payload(sequence))
    with sessions() as db:
        assert db.scalar(select(Conversation)).status == "incomplete"

    ingest(sessions, payload(5))
    with sessions() as db:
        assert db.scalar(select(Conversation)).status == "incomplete"

    ingest(sessions, payload(7))
    with sessions() as db:
        assert db.scalar(select(Conversation)).status == "active"
        assert db.scalar(select(Conversation)).first_sequence_no == 4


def test_completed_conversation_status_is_preserved(contract_db):
    sessions = contract_db
    ingest(sessions, payload(4))
    with sessions.begin() as db:
        db.execute(
            text(
                "UPDATE conversations SET status='completed' "
                "WHERE tenant_id='tenant-contract' AND conversation_id='conversation-contract'"
            )
        )
    assert ingest(sessions, payload(5)).status == "accepted"
    with sessions() as db:
        conversation = db.scalar(select(Conversation))
        assert conversation.status == "completed"
        assert conversation.last_sequence_no == 5
    assert counts(sessions) == (2, 2)


def test_late_event_updates_only_its_conversation_projection(contract_db):
    sessions = contract_db
    ingest(sessions, payload(2, conversation_id="gap-conversation"))
    ingest(sessions, payload(0, conversation_id="gap-conversation"))
    ingest(sessions, payload(4, conversation_id="unrelated-conversation"))
    ingest(sessions, payload(1, conversation_id="gap-conversation"))
    with sessions() as db:
        states = {
            row.conversation_id: (row.status, row.first_sequence_no, row.last_sequence_no)
            for row in db.scalars(select(Conversation)).all()
        }
    assert states == {
        "gap-conversation": ("active", 0, 2),
        "unrelated-conversation": ("active", 4, 4),
    }
