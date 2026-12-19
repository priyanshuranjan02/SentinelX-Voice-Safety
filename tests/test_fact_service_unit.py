"""Focused unit tests for the authenticated fact persistence boundary."""

from contextlib import contextmanager
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from src.api.routes import facts as facts_route
from src.api.rate_limit import RateLimitExceeded, RateLimitUnavailable
from src.facts import service
from src.facts.credentials import (
    ProducerAuthenticationError,
    ProducerAuthorizationError,
    ProducerPrincipal,
)
from src.schemas.events import make_evidence_reference
from src.schemas.facts import StructuredFactIn


class FakeSession:
    def __init__(self, existing=None):
        self.existing = existing
        self.in_transaction = False
        self.scalar_calls = 0
        self.execute_calls = []
        self.rollback_calls = 0

    @contextmanager
    def begin(self):
        self.in_transaction = True
        try:
            yield self
        except Exception:
            self.rollback_calls += 1
            raise
        finally:
            self.in_transaction = False

    def scalar(self, _statement):
        assert self.in_transaction
        self.scalar_calls += 1
        return self.existing

    def execute(self, statement, parameters=None):
        assert self.in_transaction
        self.execute_calls.append((str(statement), parameters))
        return SimpleNamespace(one_or_none=lambda: None)

    def rollback(self):
        self.rollback_calls += 1


class FakeInsertSession(FakeSession):
    def __init__(self, scalar_results, insert_result):
        super().__init__()
        self.scalar_results = iter(scalar_results)
        self.insert_result = insert_result

    def scalar(self, _statement):
        assert self.in_transaction
        self.scalar_calls += 1
        return next(self.scalar_results)

    def execute(self, statement, parameters=None):
        assert self.in_transaction
        self.execute_calls.append((str(statement), parameters))
        if "pg_advisory_xact_lock" in str(statement):
            return SimpleNamespace(one_or_none=lambda: None)
        return SimpleNamespace(one_or_none=lambda: self.insert_result)


def fact_payload():
    return StructuredFactIn.model_validate({
        "fact_id": "fact-unit-1",
        "schema_version": 1,
        "tenant_id": "tenant-unit",
        "conversation_id": "conversation-unit",
        "agent_id": "agent-unit",
        "fact_type": "identity.verification",
        "fact_payload": {
            "subject_id": "account-unit",
            "method": "document",
            "result": "passed",
            "verification_reference": "verification-unit",
        },
        "occurred_at": "2026-12-04T10:00:00Z",
        "source_system": "unit-producer",
        "evidence_references": [make_evidence_reference("event-unit", 4, "verified")],
    })


def principal(credential_id="pc_unit_credential"):
    return ProducerPrincipal(
        credential_id=credential_id,
        tenant_id="tenant-unit",
        agent_id="agent-unit",
    )


def request(redis_client, host="203.0.113.9"):
    return SimpleNamespace(
        app=SimpleNamespace(state=SimpleNamespace(redis_client=redis_client)),
        client=SimpleNamespace(host=host),
        headers={"x-forwarded-for": "198.51.100.99"},
    )


def stored_duplicate(payload, authenticated_principal):
    return SimpleNamespace(
        fact_id=payload.fact_id,
        content_sha256=service._canonical_hash(payload, authenticated_principal.credential_id),
        recorded_at=datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc),
        provenance_status="authenticated_producer_claim",
    )


def test_public_ingest_fact_authenticates_once_inside_transaction(monkeypatch):
    payload = fact_payload()
    authenticated_principal = principal()
    db = FakeSession(stored_duplicate(payload, authenticated_principal))
    authentication_calls = []

    def authenticate(session, authorization, *, pepper):
        assert session is db and session.in_transaction
        authentication_calls.append((authorization, pepper))
        return authenticated_principal

    monkeypatch.setattr(service, "authenticate_producer", authenticate)

    result = service.ingest_fact(db, payload, "Bearer producer-token", pepper=b"p" * 32)

    assert result.status == "duplicate"
    assert result.fact_id == payload.fact_id
    assert authentication_calls == [("Bearer producer-token", b"p" * 32)]
    assert "pg_advisory_xact_lock" in db.execute_calls[0][0]
    assert db.execute_calls[0][1] == {"fact_key": f"sentinelx:structured-fact:{payload.fact_id}"}
    assert db.scalar_calls == 1
    assert db.in_transaction is False


def test_authenticated_persistence_uses_principal_credential_for_idempotency():
    payload = fact_payload()
    first_principal = principal("pc_first_credential")
    db = FakeSession(stored_duplicate(payload, first_principal))

    with db.begin():
        result = service._persist_authenticated_fact(db, payload, first_principal)
    assert result.status == "duplicate"

    with pytest.raises(service.FactConflictError):
        with db.begin():
            service._persist_authenticated_fact(db, payload, principal("pc_other_credential"))

    assert db.scalar_calls == 2
    assert db.in_transaction is False


def test_public_ingest_fact_preserves_accepted_persistence_path(monkeypatch):
    payload = fact_payload()
    authenticated_principal = principal()
    event = SimpleNamespace(
        id=41,
        event_id="event-unit",
        tenant_id=payload.tenant_id,
        conversation_id=payload.conversation_id,
        agent_id=payload.agent_id,
        sequence_no=4,
        text="verified",
    )
    recorded_at = datetime(2026, 12, 4, 10, 0, tzinfo=timezone.utc)
    insert_result = SimpleNamespace(fact_id=payload.fact_id, recorded_at=recorded_at)
    db = FakeInsertSession(
        [None, SimpleNamespace(tenant_id=payload.tenant_id, conversation_id=payload.conversation_id), event.id, event],
        insert_result,
    )
    monkeypatch.setattr(service, "pepper_bytes", lambda: b"p" * 32)
    monkeypatch.setattr(service, "authenticate_producer", lambda *_args, **_kwargs: authenticated_principal)

    result = service.ingest_fact(db, payload, "Bearer producer-token")

    assert result.status == "accepted"
    assert result.fact_id == payload.fact_id
    assert result.recorded_at == recorded_at
    assert result.provenance_status == "authenticated_producer_claim"
    assert db.scalar_calls == 4
    assert db.in_transaction is False


def test_public_ingest_fact_authorizes_within_transaction_and_rolls_back(monkeypatch):
    payload = fact_payload()
    unauthorized = ProducerPrincipal("pc_other", "other-tenant", "agent-unit")
    db = FakeSession()
    auth_transaction_states = []

    def authenticate(session, _authorization, *, pepper):
        auth_transaction_states.append(session.in_transaction)
        return unauthorized

    monkeypatch.setattr(service, "authenticate_producer", authenticate)

    with pytest.raises(ProducerAuthorizationError):
        service.ingest_fact(db, payload, "Bearer producer-token", pepper=b"p" * 32)

    assert auth_transaction_states == [True]
    assert db.scalar_calls == 0
    assert db.rollback_calls >= 1
    assert db.in_transaction is False


def test_fact_ip_limiter_runs_before_authentication_and_uses_direct_peer(monkeypatch):
    payload = fact_payload()
    calls = []

    def limit(_redis, *, namespace, identity, limit):
        calls.append((namespace, identity, limit))
        raise RateLimitExceeded(17)

    monkeypatch.setattr(facts_route, "consume_limit", limit)
    monkeypatch.setattr(facts_route, "ingest_fact", lambda *_args, **_kwargs: pytest.fail("authentication ran before IP limit"))

    with pytest.raises(HTTPException) as error:
        facts_route.submit_fact(payload, request(object()), authorization="Bearer token", db=FakeSession())

    assert error.value.status_code == 429
    assert error.value.headers["Retry-After"] == "17"
    assert calls == [("fact-ip-minute", "203.0.113.9", 300)]


def test_fact_credential_limiter_runs_after_scoped_authentication_in_transaction(monkeypatch):
    payload = fact_payload()
    authenticated_principal = principal()
    db = FakeSession(stored_duplicate(payload, authenticated_principal))
    calls = []

    monkeypatch.setattr(service, "pepper_bytes", lambda: b"p" * 32)
    monkeypatch.setattr(service, "authenticate_producer", lambda *_args, **_kwargs: authenticated_principal)

    def limit(_redis, *, namespace, identity, limit):
        calls.append((namespace, identity, limit))
        if namespace == "fact-credential-minute":
            assert db.in_transaction is True

    monkeypatch.setattr(facts_route, "consume_limit", limit)

    result = facts_route.submit_fact(payload, request(object()), authorization="Bearer token", db=db)

    assert result.status == "duplicate"
    assert calls == [
        ("fact-ip-minute", "203.0.113.9", 300),
        ("fact-credential-minute", authenticated_principal.credential_id, 120),
    ]


@pytest.mark.parametrize(
    ("auth_error", "status_code"),
    [(ProducerAuthenticationError(), 401), (ProducerAuthorizationError(), 403)],
)
def test_invalid_or_out_of_scope_producer_does_not_consume_credential_limit(
    monkeypatch, auth_error, status_code
):
    payload = fact_payload()
    db = FakeSession()
    limiter_calls = []
    monkeypatch.setattr(service, "pepper_bytes", lambda: b"p" * 32)
    if isinstance(auth_error, ProducerAuthenticationError):
        monkeypatch.setattr(service, "authenticate_producer", lambda *_args, **_kwargs: (_ for _ in ()).throw(auth_error))
    else:
        monkeypatch.setattr(
            service,
            "authenticate_producer",
            lambda *_args, **_kwargs: ProducerPrincipal("pc_other", "tenant-other", "agent-unit"),
        )

    monkeypatch.setattr(
        facts_route,
        "consume_limit",
        lambda _redis, *, namespace, **_kwargs: limiter_calls.append(namespace),
    )

    with pytest.raises(HTTPException) as error:
        facts_route.submit_fact(payload, request(object()), authorization="Bearer token", db=db)

    assert error.value.status_code == status_code
    assert limiter_calls == ["fact-ip-minute"]


def test_credential_redis_failure_returns_503_and_rolls_back_before_persistence(monkeypatch):
    payload = fact_payload()
    authenticated_principal = principal()
    db = FakeSession()
    calls = []
    monkeypatch.setattr(service, "pepper_bytes", lambda: b"p" * 32)
    monkeypatch.setattr(service, "authenticate_producer", lambda *_args, **_kwargs: authenticated_principal)

    def limit(_redis, *, namespace, **_kwargs):
        calls.append(namespace)
        if namespace == "fact-credential-minute":
            raise RateLimitUnavailable

    monkeypatch.setattr(facts_route, "consume_limit", limit)

    with pytest.raises(HTTPException) as error:
        facts_route.submit_fact(payload, request(object()), authorization="Bearer token", db=db)

    assert error.value.status_code == 503
    assert error.value.detail == "Fact ingestion is temporarily unavailable"
    assert calls == ["fact-ip-minute", "fact-credential-minute"]
    assert db.scalar_calls == 0
    assert db.rollback_calls >= 1
    assert db.in_transaction is False


def test_credential_limit_exceeded_returns_429_and_rolls_back(monkeypatch):
    payload = fact_payload()
    authenticated_principal = principal()
    db = FakeSession()
    monkeypatch.setattr(service, "pepper_bytes", lambda: b"p" * 32)
    monkeypatch.setattr(service, "authenticate_producer", lambda *_args, **_kwargs: authenticated_principal)

    def limit(_redis, *, namespace, **_kwargs):
        if namespace == "fact-credential-minute":
            raise RateLimitExceeded(11)

    monkeypatch.setattr(facts_route, "consume_limit", limit)

    with pytest.raises(HTTPException) as error:
        facts_route.submit_fact(payload, request(object()), authorization="Bearer token", db=db)

    assert error.value.status_code == 429
    assert error.value.headers["Retry-After"] == "11"
    assert db.scalar_calls == 0
    assert db.rollback_calls >= 1
    assert db.in_transaction is False


def test_missing_redis_client_fails_closed_before_fact_service(monkeypatch):
    monkeypatch.setattr(
        facts_route,
        "ingest_fact",
        lambda *_args, **_kwargs: pytest.fail("fact service must not run without Redis"),
    )

    with pytest.raises(HTTPException) as error:
        facts_route.submit_fact(fact_payload(), request(None), authorization="Bearer token", db=FakeSession())

    assert error.value.status_code == 503
    assert error.value.detail == "Fact ingestion is temporarily unavailable"
