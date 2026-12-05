"""Structured fact persistence tests using isolated disposable PostgreSQL schemas."""

import os
import uuid
from datetime import datetime, timedelta, timezone
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from postgres_test_support import install_test_search_path, validate_test_database_url
from src.core.config import settings
from src.db.base import Base
from src.db.models import Conversation, OutboxRecord, ProducerCredential, StructuredFactRecord, VoiceEvent
from src.db.session import get_db
from src.facts.credentials import (
    ProducerAuthenticationError,
    ProducerAuthorizationError,
    authenticate_producer,
    issue_producer_credential,
    revoke_producer_credential,
    rotate_producer_credential,
    _digest,
)
from src.facts.service import FactConflictError, FactConsistencyError, FactNotFound, ingest_fact
from src.schemas.events import make_evidence_reference
from src.schemas.facts import StructuredFactIn

TEST_DATABASE_URL = os.getenv("TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL,
    reason="requires an explicit disposable PostgreSQL database via TEST_DATABASE_URL",
)
TEST_PEPPER = b"p" * 32


@pytest.fixture
def fact_sessions():
    url = validate_test_database_url(
        TEST_DATABASE_URL, settings.database_url, required_database="sentinelx_test"
    )
    admin = create_engine(url, connect_args={"connect_timeout": 5})
    schema = f"sentinelx_facts_{uuid.uuid4().hex}"
    engine = None
    created = False
    try:
        from sqlalchemy import text

        with admin.begin() as conn:
            conn.execute(text(f'CREATE SCHEMA "{schema}"'))
        created = True
        engine = create_engine(url, connect_args={"connect_timeout": 5})
        install_test_search_path(engine, schema)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        with sessions.begin() as db:
            db.add(Conversation(tenant_id="tenant-1", conversation_id="conversation-1",
                                status="active", first_sequence_no=4, last_sequence_no=4))
            db.add(Conversation(tenant_id="tenant-2", conversation_id="conversation-2",
                                status="active", first_sequence_no=8, last_sequence_no=8))
            db.add(VoiceEvent(
                event_id="event-1", schema_version=1, event_type="transcript.segment",
                tenant_id="tenant-1", conversation_id="conversation-1", agent_id="agent-1",
                sequence_no=4, speaker="agent", text="customer verified",
                occurred_at=datetime.fromisoformat("2026-12-04T10:00:00+00:00"),
            ))
            db.add(OutboxRecord(event_id="event-1", payload={"event_id": "event-1"}))
            db.add(VoiceEvent(
                event_id="event-2", schema_version=1, event_type="transcript.segment",
                tenant_id="tenant-2", conversation_id="conversation-2", agent_id="agent-2",
                sequence_no=8, speaker="agent", text="other tenant evidence",
                occurred_at=datetime.fromisoformat("2026-12-04T10:00:00+00:00"),
            ))
            db.add(OutboxRecord(event_id="event-2", payload={"event_id": "event-2"}))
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
def producer_token(fact_sessions):
    with fact_sessions() as db:
        issued = issue_producer_credential(
            db, tenant_id="tenant-1", agent_id="agent-1", name="test producer", pepper=TEST_PEPPER
        )
    return f"Bearer {issued.token}"


def fact(**changes):
    data = {
        "fact_id": "fact-1", "schema_version": 1, "tenant_id": "tenant-1",
        "conversation_id": "conversation-1", "agent_id": "agent-1",
        "fact_type": "identity.verification",
        "fact_payload": {"subject_id": "account-1", "method": "document", "result": "passed",
                         "verification_reference": "verify-1"},
        "occurred_at": "2026-12-04T10:00:00Z", "source_system": "producer-a",
        "evidence_references": [make_evidence_reference("event-1", 4, "customer verified")],
    }
    data.update(changes)
    return StructuredFactIn.model_validate(data)


def test_fact_idempotency_conflicts_and_evidence_validation(fact_sessions, producer_token):
    with fact_sessions() as db:
        first = ingest_fact(db, fact(), producer_token, pepper=TEST_PEPPER)
    with fact_sessions() as db:
        duplicate = ingest_fact(db, fact(), producer_token, pepper=TEST_PEPPER)
    assert first.status == "accepted"
    assert duplicate.status == "duplicate"
    assert first.provenance_status == "authenticated_producer_claim"
    assert duplicate.recorded_at == first.recorded_at
    with fact_sessions() as db:
        with pytest.raises(FactConflictError):
            ingest_fact(db, fact(fact_payload={**fact().fact_payload, "subject_id": "account-2"}),
                        producer_token, pepper=TEST_PEPPER)
    with fact_sessions() as db:
        assert db.scalar(select(func.count()).select_from(StructuredFactRecord)) == 1


def test_rejects_missing_conversation_and_cross_conversation_evidence(fact_sessions, producer_token):
    with fact_sessions() as db:
        with pytest.raises(FactNotFound):
            ingest_fact(db, fact(conversation_id="missing"), producer_token, pepper=TEST_PEPPER)
    with fact_sessions() as db:
        with pytest.raises(FactConsistencyError):
            ingest_fact(db, fact(evidence_references=[make_evidence_reference("event-1", 4, "wrong")]),
                        producer_token, pepper=TEST_PEPPER)


@pytest.mark.parametrize("bad_reference", [
    make_evidence_reference("missing-event", 4, "text"),
    make_evidence_reference("event-2", 8, "other tenant evidence"),
])
def test_rejects_nonexistent_and_cross_tenant_evidence(fact_sessions, producer_token, bad_reference):
    with fact_sessions() as db:
        with pytest.raises(FactConsistencyError):
            ingest_fact(db, fact(evidence_references=[bad_reference]), producer_token, pepper=TEST_PEPPER)


def test_rejects_agent_and_source_event_ownership_mismatch(fact_sessions, producer_token):
    with fact_sessions() as db:
        with pytest.raises(ProducerAuthorizationError):
            ingest_fact(db, fact(agent_id="agent-2"), producer_token, pepper=TEST_PEPPER)
    with fact_sessions() as db:
        with pytest.raises(FactConsistencyError, match="source_event_id"):
            ingest_fact(db, fact(source_event_id="event-2"), producer_token, pepper=TEST_PEPPER)


def test_credential_from_another_tenant_cannot_submit_fact(fact_sessions):
    with fact_sessions() as db:
        other_tenant = issue_producer_credential(
            db, tenant_id="tenant-2", agent_id="agent-2", name="other tenant", pepper=TEST_PEPPER
        )
    with fact_sessions() as db:
        with pytest.raises(ProducerAuthorizationError):
            ingest_fact(db, fact(), f"Bearer {other_tenant.token}", pepper=TEST_PEPPER)


def test_concurrent_identical_fact_submissions_are_idempotent(fact_sessions, producer_token):
    barrier = Barrier(2)

    def submit():
        with fact_sessions() as db:
            barrier.wait(timeout=10)
            return ingest_fact(db, fact(), producer_token, pepper=TEST_PEPPER).status

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = [f.result(timeout=20) for f in [pool.submit(submit), pool.submit(submit)]]
    assert sorted(statuses) == ["accepted", "duplicate"]
    with fact_sessions() as db:
        assert db.scalar(select(func.count()).select_from(StructuredFactRecord)) == 1


def test_fact_api_status_codes_and_response(fact_sessions, producer_token, monkeypatch, caplog):
    from src.main import app

    def override_db():
        with fact_sessions() as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    monkeypatch.setattr(settings, "producer_credential_pepper", SecretStr(TEST_PEPPER.hex()))
    try:
        client = TestClient(app)
        request = fact().model_dump(mode="json")
        headers = {"Authorization": producer_token}
        missing = client.post("/api/v1/facts", json=request)
        invalid = client.post("/api/v1/facts", json=request,
                              headers={"Authorization": "Bearer invalid-token"})
        unknown = client.post("/api/v1/facts", json=request, headers={
            "Authorization": "Bearer pc_" + "f" * 32 + "." + "z" * 43
        })
        assert missing.status_code == invalid.status_code == unknown.status_code == 401
        assert missing.json() == invalid.json() == unknown.json()
        raw_token = producer_token.split(" ", 1)[1]
        assert raw_token not in invalid.text
        assert client.post("/api/v1/facts", json={**request, "source_system": "trusted-system"}).status_code == 401
        accepted = client.post("/api/v1/facts", json=request, headers=headers)
        assert accepted.status_code == 202
        assert accepted.json()["status"] == "accepted"
        assert accepted.json()["provenance_status"] == "authenticated_producer_claim"
        assert raw_token not in accepted.text
        duplicate = client.post("/api/v1/facts", json=request, headers=headers)
        assert duplicate.status_code == 202
        assert duplicate.json()["status"] == "duplicate"
        assert client.post("/api/v1/facts", json=request).status_code == 401
        conflict_payload = {**request, "source_system": "another-producer"}
        conflict = client.post("/api/v1/facts", json=conflict_payload, headers=headers)
        assert conflict.status_code == 409
        for override in ({"tenant_id": "tenant-2"}, {"agent_id": "agent-2"}):
            denied = client.post("/api/v1/facts", json={**request, **override}, headers=headers)
            assert denied.status_code == 403
        invalid = client.post("/api/v1/facts", json={**request, "recorded_at": "2026-12-04T12:00:00Z"},
                              headers=headers)
        assert invalid.status_code == 422
        assert raw_token not in caplog.text
    finally:
        app.dependency_overrides.pop(get_db, None)


def test_credentials_store_only_hmac_and_authenticate(fact_sessions, producer_token):
    credential_id, secret = producer_token.removeprefix("Bearer ").split(".", 1)
    with fact_sessions() as db:
        credential = db.get(ProducerCredential, credential_id)
        assert credential is not None
        assert credential.secret_hash == _digest(TEST_PEPPER, credential_id, secret)
        assert secret not in credential.secret_hash
        principal = authenticate_producer(db, producer_token, pepper=TEST_PEPPER)
        assert (principal.tenant_id, principal.agent_id) == ("tenant-1", "agent-1")
    with fact_sessions() as db:
        issued = issue_producer_credential(
            db, tenant_id="tenant-1", agent_id="agent-1", name="repr check", pepper=TEST_PEPPER
        )
        assert issued.token.split(".", 1)[1] not in repr(issued)
    with fact_sessions() as db:
        with pytest.raises(ProducerAuthenticationError):
            authenticate_producer(db, f"Bearer {credential_id}.{secret[:-1]}x", pepper=TEST_PEPPER)


def test_expired_and_revoked_credentials_are_rejected(fact_sessions, producer_token):
    credential_id, secret = producer_token.removeprefix("Bearer ").split(".", 1)
    with fact_sessions() as db:
        credential = db.get(ProducerCredential, credential_id)
        credential.revoked_at = datetime.now(timezone.utc)
        db.commit()
    with fact_sessions() as db:
        with pytest.raises(ProducerAuthenticationError):
            authenticate_producer(db, f"Bearer {credential_id}.{secret}", pepper=TEST_PEPPER)

    expired_id = "pc_" + uuid.uuid4().hex
    expired_secret = "expired-test-secret"
    with fact_sessions() as db:
        db.add(ProducerCredential(
            credential_id=expired_id, tenant_id="tenant-1", agent_id="agent-1", name="expired",
            secret_hash=_digest(TEST_PEPPER, expired_id, expired_secret),
            created_at=datetime.now(timezone.utc) - timedelta(days=2),
            expires_at=datetime.now(timezone.utc) - timedelta(days=1),
        ))
        db.commit()
    with fact_sessions() as db:
        with pytest.raises(ProducerAuthenticationError):
            authenticate_producer(db, f"Bearer {expired_id}.{expired_secret}", pepper=TEST_PEPPER)


def test_rotation_revokes_old_token_and_preserves_fact_history(fact_sessions, producer_token):
    with fact_sessions() as db:
        ingest_fact(db, fact(), producer_token, pepper=TEST_PEPPER)
    old_id = producer_token.split(" ", 1)[1].split(".", 1)[0]
    with fact_sessions() as db:
        rotated = rotate_producer_credential(
            db, old_id, tenant_id="tenant-1", agent_id="agent-1", name="rotated",
            pepper=TEST_PEPPER,
        )
    with fact_sessions() as db:
        with pytest.raises(ProducerAuthenticationError):
            authenticate_producer(db, producer_token, pepper=TEST_PEPPER)
    with fact_sessions() as db:
        assert authenticate_producer(db, f"Bearer {rotated.token}", pepper=TEST_PEPPER).credential_id == rotated.credential_id
    with fact_sessions() as db:
        with pytest.raises(FactConflictError):
            ingest_fact(db, fact(), f"Bearer {rotated.token}", pepper=TEST_PEPPER)
    with fact_sessions() as db:
        assert db.scalar(select(func.count()).select_from(StructuredFactRecord)) == 1


def test_revocation_retains_fact_history(fact_sessions, producer_token):
    with fact_sessions() as db:
        ingest_fact(db, fact(), producer_token, pepper=TEST_PEPPER)
    credential_id = producer_token.split(" ", 1)[1].split(".", 1)[0]
    with fact_sessions() as db:
        assert revoke_producer_credential(db, credential_id)
    with fact_sessions() as db:
        assert db.scalar(select(func.count()).select_from(StructuredFactRecord)) == 1


def test_concurrent_credential_verification(fact_sessions, producer_token):
    barrier = Barrier(2)

    def verify():
        with fact_sessions() as db:
            barrier.wait(timeout=10)
            with db.begin():
                return authenticate_producer(db, producer_token, pepper=TEST_PEPPER).credential_id

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(verify), pool.submit(verify)]
        assert futures[0].result(timeout=20) == futures[1].result(timeout=20)
