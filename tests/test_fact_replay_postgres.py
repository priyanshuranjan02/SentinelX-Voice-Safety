"""PostgreSQL integration coverage for authenticated fact replay snapshots."""

from concurrent.futures import ThreadPoolExecutor
import os
import uuid
from datetime import datetime, timedelta, timezone
from threading import Barrier

import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.db.base import Base
from src.db.models import (
    Conversation, ConversationEvaluationReplay, ConversationEvaluationReplayFact,
    EvaluationRun, OutboxRecord, PolicyVersion, ProducerCredential,
    StructuredFactRecord, VoiceEvent,
)
from src.facts.credentials import issue_producer_credential
from src.facts.service import ingest_fact
from src.policies.registry import activate_policy_version, create_policy_draft
from src.policies.replay import replay_conversation_policy
from src.policies.templates import policy_templates
from src.schemas.events import make_evidence_reference
from src.schemas.facts import StructuredFactIn

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="requires TEST_DATABASE_URL targeting disposable sentinelx_test",
)
TEST_PEPPER = b"r" * 32
EVENT_TIME = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)


@pytest.fixture
def replay_sessions():
    url = validate_test_database_url(
        TEST_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
    )
    admin = create_engine(url, connect_args={"connect_timeout": 5})
    schema = f"sentinelx_replay_{uuid.uuid4().hex}"
    engine = None
    created = False
    try:
        from sqlalchemy import text

        with admin.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        engine = create_engine(
            url, pool_size=5, max_overflow=0,
            connect_args={
                "connect_timeout": 5,
                "options": f"-c search_path={schema} -c statement_timeout=20000 -c lock_timeout=5000",
            },
        )
        install_test_search_path(engine, schema)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        now = EVENT_TIME
        with sessions.begin() as db:
            db.add(Conversation(
                tenant_id="tenant-r", conversation_id="conversation-r", status="active",
                first_sequence_no=4, last_sequence_no=5,
            ))
            for sequence, event_id, text_value, occurred in (
                (4, "event-r4", "identity checked", now),
                (6, "event-r5", "payment initiated", now + timedelta(seconds=1)),
            ):
                db.add(VoiceEvent(
                    event_id=event_id, schema_version=1, event_type="transcript.segment",
                    tenant_id="tenant-r", conversation_id="conversation-r", agent_id="agent-r",
                    sequence_no=sequence, speaker="agent", text=text_value, occurred_at=occurred,
                ))
                db.add(OutboxRecord(event_id=event_id, payload={"event_id": event_id}))
        yield sessions
    finally:
        if engine is not None:
            engine.dispose()
        if created:
            from sqlalchemy import text

            with admin.begin() as conn:
                conn.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture
def replay_context(replay_sessions):
    with replay_sessions() as db:
        issued = issue_producer_credential(
            db, tenant_id="tenant-r", agent_id="agent-r", name="replay producer", pepper=TEST_PEPPER
        )
    with replay_sessions.begin() as db:
        template = policy_templates()[0]
        definition = create_policy_draft(
            db, tenant_id="tenant-r", owner_id="owner-r",
            draft=template.model_copy(update={"policy_id": "replay-policy"}),
        )
        activate_policy_version(
            db, tenant_id="tenant-r", policy_id="replay-policy", version=definition.version,
            approved_by="reviewer", approval_reference="approval-r",
            approved_at=datetime.now(timezone.utc),
        )
        persisted = db.scalar(select(PolicyVersion).where(
            PolicyVersion.tenant_id == "tenant-r",
            PolicyVersion.policy_id == "replay-policy",
            PolicyVersion.version == definition.version,
        ))
        assert persisted is not None, (definition.policy_id, definition.version)
    return issued.token, "replay-policy", definition.version


def _fact(event_id, sequence_no, text_value, occurred_at, *, fact_id="claim-r", result="passed"):
    return StructuredFactIn.model_validate({
        "fact_id": fact_id, "schema_version": 1, "tenant_id": "tenant-r",
        "conversation_id": "conversation-r", "agent_id": "agent-r",
        "fact_type": "identity.verification",
        "fact_payload": {"subject_id": "account-r", "method": "document", "result": result,
                         "verification_reference": "verification-r"},
        "occurred_at": occurred_at,
        "source_system": "producer-r",
        "evidence_references": [make_evidence_reference(event_id, sequence_no, text_value)],
    })


def _replay(db, policy_id, version, *, boundary_event="event-r5", boundary_sequence=6):
    return replay_conversation_policy(
        db, tenant_id="tenant-r", conversation_id="conversation-r", policy_id=policy_id,
        policy_version=version, boundary_sequence_no=boundary_sequence,
        boundary_event_id=boundary_event,
    )


def test_replay_is_idempotent_and_preserves_evaluation_history(replay_sessions, replay_context):
    token, policy_id, version = replay_context
    with replay_sessions() as db:
        ingest_fact(db, _fact("event-r4", 4, "identity checked", EVENT_TIME,
                              result="passed"), f"Bearer {token}", pepper=TEST_PEPPER)
    with replay_sessions() as db:
        first = _replay(db, policy_id, version)
    with replay_sessions() as db:
        duplicate = _replay(db, policy_id, version)
    assert first.status == "accepted"
    assert duplicate.status == "duplicate"
    assert duplicate.replay_id == first.replay_id
    assert duplicate.evaluation == first.evaluation
    with replay_sessions() as db:
        assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay)) == 1
        assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplayFact)) == 1
        assert db.scalar(select(func.count()).select_from(EvaluationRun)) == 0


def test_replay_reports_gaps_and_excludes_unverified_historical_claims(replay_sessions, replay_context):
    token, policy_id, version = replay_context
    with replay_sessions.begin() as db:
        cred = db.scalar(select(ProducerCredential).where(ProducerCredential.tenant_id == "tenant-r"))
        now = datetime.now(timezone.utc)
        db.add(StructuredFactRecord(
            fact_id="unverified-r", schema_version=1, tenant_id="tenant-r",
            conversation_id="conversation-r", agent_id="agent-r", fact_type="identity.verification",
            fact_payload={"subject_id": "account-r", "method": "document", "result": "passed",
                          "verification_reference": "unverified-r"},
            occurred_at=now, source_system="legacy", source_event_id="event-r4",
            evidence_references=[make_evidence_reference("event-r4", 4, "identity checked")
                                 .model_dump(mode="json")],
            content_sha256="a" * 64, provenance_status="unverified_producer_claim",
            producer_credential_id=None, authenticated_tenant_id=None, authenticated_agent_id=None,
        ))
        assert cred is not None
    with replay_sessions() as db:
        result = _replay(db, policy_id, version)
    assert result.completeness_status.value == "sequence_gap"
    assert result.facts_excluded == 1
    assert result.facts_eligible == 0
    assert "does not prove" in result.trust_note


def test_concurrent_identical_replay_requests_create_one_snapshot(replay_sessions, replay_context):
    token, policy_id, version = replay_context
    with replay_sessions() as db:
        ingest_fact(db, _fact("event-r4", 4, "identity checked", EVENT_TIME),
                    f"Bearer {token}", pepper=TEST_PEPPER)
    barrier = Barrier(2)

    def run():
        with replay_sessions() as db:
            barrier.wait(timeout=10)
            return _replay(db, policy_id, version).replay_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        replay_ids = [future.result(timeout=30) for future in (pool.submit(run), pool.submit(run))]
    assert replay_ids[0] == replay_ids[1]
    with replay_sessions() as db:
        assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay)) == 1


def test_replay_boundary_is_explicit_and_invalid_boundary_is_rejected(replay_sessions, replay_context):
    from src.policies.replay import ReplayInputError

    _token, policy_id, version = replay_context
    with replay_sessions() as db:
        with pytest.raises(ReplayInputError, match="boundary event ID"):
            _replay(db, policy_id, version, boundary_event="event-r4", boundary_sequence=6)


def test_no_facts_is_inconclusive_and_boundary_change_is_a_new_replay(replay_sessions, replay_context):
    _token, policy_id, version = replay_context
    with replay_sessions() as db:
        first = _replay(db, policy_id, version, boundary_event="event-r4", boundary_sequence=4)
    assert first.completeness_status.value == "no_facts"
    assert first.evaluation.outcome.value == "inconclusive"
    with replay_sessions() as db:
        second = _replay(db, policy_id, version)
    assert first.replay_id != second.replay_id
    with replay_sessions() as db:
        assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay)) == 2


def test_failed_evaluation_rolls_back_replay_and_fact_links(replay_sessions, replay_context, monkeypatch):
    token, policy_id, version = replay_context
    with replay_sessions() as db:
        ingest_fact(db, _fact("event-r4", 4, "identity checked", EVENT_TIME),
                    f"Bearer {token}", pepper=TEST_PEPPER)

    def fail(*_args, **_kwargs):
        raise RuntimeError("injected deterministic evaluator failure")

    from src.policies import service

    monkeypatch.setattr(service, "evaluate_historical_policy", fail)
    with replay_sessions() as db:
        with pytest.raises(RuntimeError, match="injected"):
            _replay(db, policy_id, version)
    with replay_sessions() as db:
        assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplay)) == 0
        assert db.scalar(select(func.count()).select_from(ConversationEvaluationReplayFact)) == 0


def test_policy_version_and_fact_set_changes_produce_new_replay_ids(replay_sessions, replay_context):
    token, policy_id, version = replay_context
    with replay_sessions() as db:
        first = _replay(db, policy_id, version)

    with replay_sessions.begin() as db:
        next_draft = create_policy_draft(
            db, tenant_id="tenant-r", owner_id="owner-r",
            draft=policy_templates()[0].model_copy(update={"policy_id": policy_id}),
        )
        activate_policy_version(
            db, tenant_id="tenant-r", policy_id=policy_id, version=next_draft.version,
            approved_by="reviewer", approval_reference="approval-r2",
            approved_at=datetime.now(timezone.utc),
        )
    with replay_sessions() as db:
        second = _replay(db, policy_id, next_draft.version)
    assert second.replay_id != first.replay_id

    with replay_sessions() as db:
        ingest_fact(db, _fact("event-r4", 4, "identity checked", EVENT_TIME),
                    f"Bearer {token}", pepper=TEST_PEPPER)
    with replay_sessions() as db:
        third = _replay(db, policy_id, next_draft.version)
    assert third.replay_id != second.replay_id
    assert third.input_facts_fingerprint != second.input_facts_fingerprint
