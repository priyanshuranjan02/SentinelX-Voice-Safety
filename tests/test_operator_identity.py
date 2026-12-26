"""Tests for the provider-neutral, fail-closed operator identity boundary."""

import pytest
import threading
from src.operators import workos_auth
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from src.core.config import settings

from src.operators.identity import (
    OperatorAuthenticationError,
    OperatorPrincipal,
    get_operator_principal,
)


class FakeVerifier:
    def __init__(self, principal=None, error=None):
        self.principal = principal
        self.error = error
        self.received_tokens = []

    async def verify_token(self, token: str) -> OperatorPrincipal:
        self.received_tokens.append(token)
        if self.error is not None:
            raise self.error
        return self.principal


def _client(verifier=None):
    app = FastAPI()
    if verifier is not None:
        app.state.operator_token_verifier = verifier

    @app.get("/protected")
    async def protected(principal: OperatorPrincipal = Depends(get_operator_principal)):
        return {"issuer": principal.issuer, "subject": principal.subject}

    return TestClient(app)


@pytest.fixture(autouse=True)
def enabled_auth_for_tests(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)


def test_missing_operator_credentials_are_rejected():
    response = _client().get("/protected")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("authorization", ["Basic token", "Bearer", "Bearer token with-space"])
def test_malformed_bearer_credentials_are_rejected(authorization):
    response = _client(FakeVerifier()).get(
        "/protected", headers={"Authorization": authorization}
    )

    assert response.status_code == 401


def test_unconfigured_verifier_fails_closed():
    response = _client().get("/protected", headers={"Authorization": "Bearer opaque-token"})

    assert response.status_code == 503
    assert response.json()["detail"] == "Operator authentication is not configured"


def test_verified_principal_is_returned_without_identity_rewriting():
    verifier = FakeVerifier(OperatorPrincipal(issuer="https://issuer.example", subject="user-17"))

    response = _client(verifier).get(
        "/protected", headers={"Authorization": "bEaReR signed-token"}
    )

    assert response.status_code == 200
    assert response.json() == {"issuer": "https://issuer.example", "subject": "user-17"}
    assert verifier.received_tokens == ["signed-token"]


def test_invalid_token_is_reported_generically():
    verifier = FakeVerifier(error=OperatorAuthenticationError())

    response = _client(verifier).get(
        "/protected", headers={"Authorization": "Bearer invalid-token"}
    )

    assert response.status_code == 401
    assert response.json()["detail"] == "Invalid operator credentials"


def test_verifier_outage_fails_closed_without_leaking_backend_error():
    response = _client(FakeVerifier(error=RuntimeError("private provider failure"))).get(
        "/protected", headers={"Authorization": "Bearer opaque-token"}
    )

    assert response.status_code == 503
    assert response.json()["detail"] == "Operator authentication is temporarily unavailable"


def test_verifier_must_return_a_validated_operator_principal():
    response = _client(FakeVerifier(principal={"issuer": "forged", "subject": "user"})).get(
        "/protected", headers={"Authorization": "Bearer opaque-token"}
    )

    assert response.status_code == 503


def test_disabled_auth_rejects_even_when_verifier_is_installed(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", False)
    verifier = FakeVerifier(OperatorPrincipal(issuer="https://issuer.example", subject="user-17"))
    response = _client(verifier).get("/protected", headers={"Authorization": "Bearer token"})
    assert response.status_code == 503
    assert verifier.received_tokens == []

def test_browser_authentication_runs_off_event_loop_thread(monkeypatch):
    thread_ids = {}

    def fake_browser_principal(request):
        thread_ids["browser"] = threading.get_ident()
        return OperatorPrincipal(
            issuer="https://issuer.example",
            subject="browser-user",
        )

    monkeypatch.setattr(
        workos_auth,
        "get_browser_principal",
        fake_browser_principal,
    )

    app = FastAPI()

    @app.get("/protected")
    async def protected(principal: OperatorPrincipal = Depends(get_operator_principal)):
        thread_ids["event_loop"] = threading.get_ident()
        return {"issuer": principal.issuer, "subject": principal.subject}

    client = TestClient(app)
    client.cookies.set("sentinelx_session", "opaque-session")
    response = client.get("/protected")

    assert response.status_code == 200
    assert response.json() == {
        "issuer": "https://issuer.example",
        "subject": "browser-user",
    }
    assert thread_ids["browser"] != thread_ids["event_loop"]