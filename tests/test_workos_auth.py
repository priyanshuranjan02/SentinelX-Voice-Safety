import json
import sys
from datetime import datetime, timedelta, timezone
from types import ModuleType, SimpleNamespace
from urllib.parse import parse_qs, urlparse
from uuid import uuid4

import pytest
import httpx
from fastapi import FastAPI, HTTPException, Response
from fastapi.testclient import TestClient
from jwt.exceptions import PyJWKClientConnectionError, PyJWKClientError
from starlette.requests import Request

from src.core.config import settings
from src.db.models import OperatorIdentity, OperatorSession
from src.operators import workos_auth


class FakeRedis:
    def __init__(self, *, transaction=None):
        self.transaction = transaction
        self.set_values = []
        self.locks = {}

    def setex(self, key, ttl, value):
        self.set_values.append((key, ttl, value))
        self.transaction = value

    def get(self, _key):
        return self.transaction

    def set(self, key, value, *, nx=False, ex=None):
        if nx and key in self.locks:
            return False
        self.locks[key] = value
        return True

    def eval(self, _script, key_count, *args):
        if key_count == 2:
            _state_key, lock_key, token = args
            if self.locks.get(lock_key) == token:
                self.transaction = None
                del self.locks[lock_key]
                return 1
            return 0
        lock_key, token = args
        if self.locks.get(lock_key) == token:
            del self.locks[lock_key]
            return 1
        return 0

    def getdel(self, _key):
        value, self.transaction = self.transaction, None
        return value


class FakeDB:
    def __init__(self, identity=None, session_row=None):
        self.identity = identity
        self.session_row = session_row
        self.added = []
        self.queries = []
        self.executed = []
        self.committed = False
        self.in_transaction = False

    def __enter__(self):
        self.in_transaction = True
        return self

    def __exit__(self, exc_type, *_args):
        self.in_transaction = False
        self.committed = exc_type is None
        return False

    def scalar(self, query):
        self.queries.append(query)
        model = query.column_descriptions[0]["entity"]
        if model is OperatorIdentity:
            return self.identity
        if model is OperatorSession:
            return self.session_row
        return None

    def execute(self, query, parameters=None):
        self.executed.append((query, parameters))
        return None

    def add(self, row):
        self.added.append(row)

    def flush(self):
        return None


class FakeFernet:
    def encrypt(self, value):
        return b"encrypted:" + value

    def decrypt(self, value):
        return value.removeprefix(b"encrypted:")


def auth_app(redis):
    app = FastAPI()
    app.state.redis_client = redis
    app.include_router(workos_auth.router, prefix="/api/v1")
    return app


def test_disabled_auth_rejects_login_even_when_route_exists(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", False)
    with TestClient(auth_app(FakeRedis())) as client:
        response = client.get("/api/v1/operator/auth/login")
    assert response.status_code == 503


def test_login_uses_single_use_server_state_pkce_and_exact_redirect(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "workos_client_id", "client_test")
    monkeypatch.setattr(settings, "workos_redirect_uri", "https://sentinelx.example/api/v1/operator/auth/callback")
    monkeypatch.setattr(settings, "public_base_url", "https://sentinelx.example")
    redis = FakeRedis()
    with TestClient(auth_app(redis)) as client:
        response = client.get("/api/v1/operator/auth/login", follow_redirects=False)
    assert response.status_code == 302
    assert len(redis.set_values) == 1
    key, ttl, stored = redis.set_values[0]
    assert key.startswith("sentinelx:auth:state:")
    assert ttl == workos_auth.STATE_TTL
    nonce, verifier = stored.split(".", 1)
    query = parse_qs(urlparse(response.headers["location"]).query)
    assert query["state"][0] == key.removeprefix("sentinelx:auth:state:")
    assert query["nonce"][0] == nonce
    assert query["code_challenge_method"] == ["S256"]
    assert len(query["code_challenge"][0]) == 43
    assert verifier
    state_cookie = next(cookie for cookie in response.headers.get_list("set-cookie") if cookie.startswith(f"{workos_auth.STATE_COOKIE}="))
    assert "HttpOnly" in state_cookie and "Secure" in state_cookie and "SameSite=lax" in state_cookie


def test_callback_rejects_missing_or_replayed_state(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    with TestClient(auth_app(FakeRedis())) as client:
        response = client.get("/api/v1/operator/auth/callback?code=code&state=missing")
    assert response.status_code == 400


def test_callback_state_must_match_the_browser_that_started_login(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)

    class StateRedis(FakeRedis):
        getdel_calls = 0

        def getdel(self, key):
            self.getdel_calls += 1
            return super().getdel(key)

    redis = StateRedis(transaction="nonce.verifier")
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "victim-did-not-start-this-state", path="/api/v1/operator/auth/callback")
        response = client.get("/api/v1/operator/auth/callback?code=code&state=attacker-state")
    assert response.status_code == 400
    assert redis.getdel_calls == 0


def test_callback_creates_opaque_cookie_only_for_provisioned_identity(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "workos_client_id", "client_test")
    monkeypatch.setattr(settings, "workos_api_key", None)
    monkeypatch.setattr(settings, "public_base_url", "https://sentinelx.example")
    monkeypatch.setattr(settings, "operator_session_absolute_ttl_seconds", 3600)
    monkeypatch.setattr(workos_auth, "_fernet", lambda: FakeFernet())
    monkeypatch.setattr(workos_auth, "_validate_access_token", lambda _token, _nonce: {
        "iss": "https://issuer.example", "sub": "operator-1", "sid": "session-1",
    })
    exchanged = {}

    def exchange(_path, fields):
        exchanged.update(fields)
        return {"access_token": "access-token", "refresh_token": "refresh-token"}

    monkeypatch.setattr(workos_auth, "_workos_post", exchange)
    identity_db = FakeDB(identity=object())
    session_db = FakeDB()

    class SessionFactory:
        def __call__(self):
            return identity_db

        def begin(self):
            return session_db

    monkeypatch.setattr(workos_auth, "SessionLocal", SessionFactory())
    redis = FakeRedis(transaction="nonce-value.verifier-value")
    state = "one-time-state"
    redis.transaction = "nonce-value.verifier-value"
    app = auth_app(redis)
    with TestClient(app) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, state, path="/api/v1/operator/auth/callback")
        response = client.get(
            f"/api/v1/operator/auth/callback?code=auth-code&state={state}",
            follow_redirects=False,
        )
    assert response.status_code == 303
    assert response.headers["location"] == "https://sentinelx.example"
    assert "client_secret" not in exchanged
    cookies = response.headers.get_list("set-cookie")
    session_cookie = next(cookie for cookie in cookies if cookie.startswith("sentinelx_session="))
    csrf_cookie = next(cookie for cookie in cookies if cookie.startswith("sentinelx_csrf="))
    assert "HttpOnly" in session_cookie
    assert "HttpOnly" not in csrf_cookie
    assert "Secure" in session_cookie
    assert len(session_db.added) == 1
    assert session_db.added[0].subject == "operator-1"
    assert session_db.added[0].cookie_hash != response.cookies[workos_auth.SESSION_COOKIE]
    assert redis.transaction is None


def test_callback_transient_provider_failure_preserves_retryable_state(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    redis = FakeRedis(transaction="nonce.verifier")
    monkeypatch.setattr(
        workos_auth,
        "_workos_post",
        lambda *_args: (_ for _ in ()).throw(workos_auth.WorkOSTransientError("unavailable")),
    )
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "state", path="/api/v1/operator/auth/callback")
        response = client.get("/api/v1/operator/auth/callback?code=code&state=state")
    assert response.status_code == 503
    assert redis.transaction == "nonce.verifier"
    assert redis.locks == {}


def test_callback_refuses_unprovisioned_identity(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "workos_client_id", "client_test")
    monkeypatch.setattr(settings, "public_base_url", "https://sentinelx.example")
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_args: {
        "access_token": "access", "refresh_token": "refresh",
    })
    monkeypatch.setattr(workos_auth, "_validate_access_token", lambda *_args: {
        "iss": "https://issuer.example", "sub": "unknown", "sid": "session-1",
    })
    monkeypatch.setattr(workos_auth, "SessionLocal", lambda: FakeDB(identity=None))
    redis = FakeRedis(transaction="nonce.verifier")
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "state", path="/api/v1/operator/auth/callback")
        response = client.get("/api/v1/operator/auth/callback?code=code&state=state")
    assert response.status_code == 401


def test_cookie_mutations_require_exact_origin_and_matching_csrf(monkeypatch):
    csrf = "csrf-token"
    row = SimpleNamespace(csrf_hash=workos_auth._digest(csrf), issuer="https://issuer.example", subject="operator-1")
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "allowed_origins", "https://sentinelx.example")
    monkeypatch.setattr(workos_auth, "_load_session", lambda *_args, **_kwargs: (row, {}))

    def request(headers):
        return Request({
            "type": "http", "method": "POST", "path": "/", "headers": headers,
            "query_string": b"", "server": ("sentinelx.example", 443),
            "client": ("127.0.0.1", 1234), "scheme": "https", "http_version": "1.1",
        })

    valid = request([
        (b"cookie", f"{workos_auth.SESSION_COOKIE}=opaque; {workos_auth.CSRF_COOKIE}={csrf}".encode()),
        (b"origin", b"https://sentinelx.example"), (b"x-csrf-token", csrf.encode()),
    ])
    assert workos_auth.authenticate_browser_request(valid) == ("https://issuer.example", "operator-1")
    invalid = request([
        (b"cookie", f"{workos_auth.SESSION_COOKIE}=opaque; {workos_auth.CSRF_COOKIE}={csrf}".encode()),
        (b"origin", b"https://attacker.example"), (b"x-csrf-token", csrf.encode()),
    ])
    with pytest.raises(HTTPException) as error:
        workos_auth.authenticate_browser_request(invalid)
    assert error.value.status_code == 403


def test_expired_session_is_rejected_before_token_use(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    request = Request({
        "type": "http", "method": "GET", "path": "/", "headers": [(b"cookie", b"sentinelx_session=opaque")],
        "query_string": b"", "server": ("sentinelx.example", 443), "client": ("127.0.0.1", 1234),
        "scheme": "https", "http_version": "1.1",
    })

    class ExpiredDB(FakeDB):
        def scalar(self, _query):
            from datetime import datetime, timedelta, timezone
            return SimpleNamespace(
                revoked_at=None, expires_at=datetime.now(timezone.utc) - timedelta(seconds=1),
                last_seen_at=datetime.now(timezone.utc),
            )

    class ExpiredSessionFactory:
        def __call__(self):
            return ExpiredDB()

        def begin(self):
            return ExpiredDB()

    monkeypatch.setattr(workos_auth, "SessionLocal", ExpiredSessionFactory())
    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(request)
    assert error.value.status_code == 401


def test_workos_access_token_signature_and_required_claims(monkeypatch):
    jwt = pytest.importorskip("jwt", reason="PyJWT is installed from the locked runtime dependencies")
    pytest.importorskip("cryptography", reason="PyJWT crypto extra verifies RSA signatures")
    from cryptography.hazmat.primitives.asymmetric import rsa
    from datetime import datetime, timedelta, timezone

    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    class SigningKey:
        key = public_key

    class FakeJWKClient:
        def __init__(self, _url, timeout, *, cache_jwk_set, lifespan):
            assert timeout == 5
            assert cache_jwk_set is True and lifespan == 300

        def get_signing_key_from_jwt(self, _token):
            return SigningKey()

    monkeypatch.setattr(jwt, "PyJWKClient", FakeJWKClient)
    monkeypatch.setattr(settings, "operator_auth_issuer", "https://issuer.example")
    monkeypatch.setattr(settings, "operator_auth_jwks_url", "https://issuer.example/jwks")
    monkeypatch.setattr(settings, "operator_auth_audience", "sentinelx-control-center")
    monkeypatch.setattr(settings, "operator_auth_allowed_algorithms", "RS256")
    monkeypatch.setattr(settings, "workos_client_id", "client-1")
    now = datetime.now(timezone.utc)
    claims = {
        "iss": "https://issuer.example", "sub": "operator-1", "sid": "session-1",
        "client_id": "client-1", "aud": "sentinelx-control-center",
        "iat": now, "exp": now + timedelta(minutes=5),
    }
    token = jwt.encode(claims, private_key, algorithm="RS256")
    assert workos_auth._validate_access_token(token)["sub"] == "operator-1"
    with pytest.raises(jwt.InvalidIssuerError):
        workos_auth._validate_access_token(jwt.encode({**claims, "iss": "https://other.example"}, private_key, algorithm="RS256"))
    with pytest.raises(ValueError, match="client binding"):
        workos_auth._validate_access_token(jwt.encode({**claims, "client_id": "another-client"}, private_key, algorithm="RS256"))
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(jwt.InvalidSignatureError):
        workos_auth._validate_access_token(jwt.encode(claims, other_key, algorithm="RS256"))
    with pytest.raises(ValueError, match="nonce"):
        workos_auth._validate_access_token(
            jwt.encode({**claims, "nonce": "wrong"}, private_key, algorithm="RS256"),
            nonce="expected",
        )


def _install_audience_validation_jwt(monkeypatch):
    fake_jwt = ModuleType("jwt")

    class FakeJWKClient:
        def __init__(self, _url, timeout, *, cache_jwk_set, lifespan):
            assert timeout == 5
            assert cache_jwk_set is True and lifespan == 300

        def get_signing_key_from_jwt(self, _token):
            return SimpleNamespace(key="verified-test-key")

    def decode(token, signing_key, *, algorithms, issuer, audience, options, leeway):
        assert signing_key == "verified-test-key"
        assert algorithms == ["RS256"]
        assert leeway == 0
        assert options["verify_aud"] is True
        assert "aud" in options["require"]
        claims = json.loads(token)
        if claims.get("iss") != issuer:
            raise ValueError("issuer mismatch")
        if "aud" not in claims:
            raise ValueError("audience claim is missing")
        token_audience = claims["aud"]
        if audience not in (token_audience if isinstance(token_audience, list) else [token_audience]):
            raise ValueError("audience mismatch")
        return claims

    fake_jwt.PyJWKClient = FakeJWKClient
    fake_jwt.decode = decode
    monkeypatch.setitem(sys.modules, "jwt", fake_jwt)
    monkeypatch.setattr(settings, "operator_auth_issuer", "https://issuer.example")
    monkeypatch.setattr(settings, "operator_auth_jwks_url", "https://issuer.example/jwks")
    monkeypatch.setattr(settings, "operator_auth_audience", "sentinelx-control-center")
    monkeypatch.setattr(settings, "operator_auth_allowed_algorithms", "RS256")
    monkeypatch.setattr(settings, "workos_client_id", "client-1")


def audience_claims(**overrides):
    return {
        "iss": "https://issuer.example",
        "sub": "operator-1",
        "sid": "session-1",
        "client_id": "client-1",
        "aud": "sentinelx-control-center",
        "iat": 1,
        "exp": 2,
        **overrides,
    }


def test_access_token_accepts_exact_configured_audience(monkeypatch):
    _install_audience_validation_jwt(monkeypatch)
    token = json.dumps(audience_claims())

    assert workos_auth._validate_access_token(token)["sub"] == "operator-1"


def test_access_token_rejects_missing_audience(monkeypatch):
    _install_audience_validation_jwt(monkeypatch)
    claims = audience_claims()
    claims.pop("aud")

    with pytest.raises(ValueError, match="audience claim is missing"):
        workos_auth._validate_access_token(json.dumps(claims))


def test_access_token_rejects_wrong_audience_when_issuer_matches(monkeypatch):
    _install_audience_validation_jwt(monkeypatch)
    token = json.dumps(audience_claims(aud="another-application"))

    with pytest.raises(ValueError, match="audience mismatch"):
        workos_auth._validate_access_token(token)


def test_refreshed_access_token_is_rejected_for_wrong_audience(monkeypatch):
    _install_audience_validation_jwt(monkeypatch)
    row = _operator_session_row()
    db = FakeDB(identity=_active_operator_identity(), session_row=row)
    _install_session_db(monkeypatch, db)
    refreshed = json.dumps(audience_claims(aud="another-application"))
    refresh_requests = []

    def refresh(_path, fields):
        refresh_requests.append(fields)
        return {"access_token": refreshed, "refresh_token": "rotated-refresh-token"}

    monkeypatch.setattr(workos_auth, "_workos_post", refresh)
    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert row.revoked_at is not None
    assert len(refresh_requests) == 1
    assert db.committed is True


def test_jwks_connection_failure_during_refresh_preserves_session_and_tokens(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)
    old_tokens = (row.access_token_encrypted, row.refresh_token_encrypted)
    refresh_requests = []

    def validate(token):
        if token == "access-token":
            raise ValueError("expired access token")
        raise PyJWKClientConnectionError("JWKS connection unavailable")

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            refresh_requests.append((url, data))
            return _provider_response(200, body={
                "access_token": "new-access-token", "refresh_token": "rotated-refresh-token",
            })

        def close(self):
            return None

    monkeypatch.setattr(workos_auth, "_validate_access_token", validate)
    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 503
    assert error.value.detail == "Operator authentication is temporarily unavailable"
    assert row.revoked_at is None
    assert (row.access_token_encrypted, row.refresh_token_encrypted) == old_tokens
    assert db.committed is True  # Read-only snapshot completed; no session state was updated.
    assert len(refresh_requests) == 1


def test_non_connection_jwks_error_remains_terminal(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)

    def validate(token):
        if token == "access-token":
            raise ValueError("expired access token")
        raise PyJWKClientError("signing key was not found")

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            return _provider_response(200, body={
                "access_token": "new-access-token", "refresh_token": "rotated-refresh-token",
            })

        def close(self):
            return None

    monkeypatch.setattr(workos_auth, "_validate_access_token", validate)
    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert error.value.detail == "Operator session is invalid or expired"
    assert row.revoked_at is not None
    assert db.committed is True


def _session_request():
    return Request({
        "type": "http", "method": "GET", "path": "/api/v1/operator/auth/session",
        "headers": [(b"cookie", b"sentinelx_session=opaque")],
        "query_string": b"", "server": ("sentinelx.example", 443),
        "client": ("127.0.0.1", 1234), "scheme": "https", "http_version": "1.1",
        "app": auth_app(FakeRedis()),
    })


def _active_operator_identity(*, is_active=True, revoked_at=None):
    return OperatorIdentity(
        operator_id=uuid4(), issuer="https://issuer.example", subject="operator-1",
        is_active=is_active, revoked_at=revoked_at,
    )


def _operator_session_row():
    now = datetime.now(timezone.utc)
    return OperatorSession(
        session_id=uuid4(), cookie_hash=workos_auth._digest("opaque"),
        issuer="https://issuer.example", subject="operator-1", workos_session_id="session-1",
        access_token_encrypted="encrypted:access-token", refresh_token_encrypted="encrypted:refresh-token",
        csrf_hash=workos_auth._digest("csrf"), created_at=now, last_seen_at=now,
        expires_at=now + timedelta(minutes=5), revoked_at=None,
    )


def _install_session_db(monkeypatch, db):
    class SessionFactory:
        def begin(self):
            return db

    monkeypatch.setattr(workos_auth, "SessionLocal", SessionFactory())
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "operator_session_idle_ttl_seconds", 1800)
    monkeypatch.setattr(workos_auth, "_fernet", lambda: FakeFernet())


def _force_access_token_refresh(monkeypatch, row):
    def validate(token):
        if token == "access-token":
            raise ValueError("expired access token")
        return {"iss": row.issuer, "sub": row.subject, "sid": row.workos_session_id}

    monkeypatch.setattr(workos_auth, "_validate_access_token", validate)


def _provider_response(status_code, *, body=None):
    return httpx.Response(
        status_code,
        request=httpx.Request("POST", "https://api.workos.com/user_management/authenticate"),
        json={} if body is None else body,
    )


def _setup_refresh_session(monkeypatch):
    row = _operator_session_row()
    db = FakeDB(identity=_active_operator_identity(), session_row=row)
    _install_session_db(monkeypatch, db)
    _force_access_token_refresh(monkeypatch, row)
    return row, db


def test_successful_refresh_rotates_encrypted_access_and_refresh_tokens(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)
    original_session_id = row.workos_session_id
    calls = []

    class ProviderClient:
        def __init__(self, **_kwargs):
            self.closed = False

        def post(self, url, *, data):
            assert db.in_transaction is False
            calls.append((url, data))
            return _provider_response(200, body={
                "access_token": "new-access-token", "refresh_token": "rotated-refresh-token",
            })

        def close(self):
            self.closed = True

    clients = []

    def client_factory(**kwargs):
        client = ProviderClient(**kwargs)
        clients.append(client)
        return client

    monkeypatch.setattr(workos_auth.httpx, "Client", client_factory)
    original_access = row.access_token_encrypted
    original_refresh = row.refresh_token_encrypted

    returned_row, claims = workos_auth._load_session(_session_request())

    assert returned_row.subject == row.subject
    assert claims["sid"] == row.workos_session_id
    assert row.workos_session_id == original_session_id
    assert row.access_token_encrypted == "encrypted:new-access-token"
    assert row.refresh_token_encrypted == "encrypted:rotated-refresh-token"
    assert row.access_token_encrypted != original_access
    assert row.refresh_token_encrypted != original_refresh
    assert row.revoked_at is None
    assert db.committed is True
    assert len(calls) == 1
    assert calls[0][0].endswith("/authenticate")
    assert calls[0][1]["grant_type"] == "refresh_token"
    assert clients[0].closed is True


def test_refresh_sid_mismatch_revokes_without_rotating_session_state(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)
    original_session_id = row.workos_session_id
    original_tokens = (row.access_token_encrypted, row.refresh_token_encrypted)

    def mismatched_session_claims(token):
        if token == "access-token":
            raise ValueError("expired access token")
        return {"iss": row.issuer, "sub": row.subject, "sid": "different-workos-session"}

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            return _provider_response(200, body={
                "access_token": "refreshed-access-token",
                "refresh_token": "rotated-refresh-token",
            })

        def close(self):
            return None

    monkeypatch.setattr(workos_auth, "_validate_access_token", mismatched_session_claims)
    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert error.value.detail == "Operator session is invalid or expired"
    assert row.revoked_at is not None
    assert (row.access_token_encrypted, row.refresh_token_encrypted) == original_tokens
    assert row.workos_session_id == original_session_id
    assert db.committed is True


@pytest.mark.parametrize("failure", ["connect", "timeout", 408, 429, 500, 502, 503])
def test_transient_refresh_failure_preserves_local_session_and_tokens(monkeypatch, failure):
    row, db = _setup_refresh_session(monkeypatch)
    old_tokens = (row.access_token_encrypted, row.refresh_token_encrypted)
    request_calls = []

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            request_calls.append((url, data))
            if failure == "connect":
                raise httpx.ConnectError("connection unavailable")
            if failure == "timeout":
                raise httpx.ReadTimeout("request timed out")
            return _provider_response(failure, body={"error": "provider unavailable"})

        def close(self):
            return None

    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 503
    assert error.value.detail == "Operator authentication is temporarily unavailable"
    assert row.revoked_at is None
    assert (row.access_token_encrypted, row.refresh_token_encrypted) == old_tokens
    assert db.committed is True  # Snapshot read transaction commits without changing tokens/session state.
    assert len(request_calls) == 1


@pytest.mark.parametrize("status_code", [400, 401, 403])
def test_terminal_refresh_rejection_revokes_local_session(monkeypatch, status_code):
    row, db = _setup_refresh_session(monkeypatch)

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            return _provider_response(status_code, body={"error": "invalid_grant"})

        def close(self):
            return None

    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert error.value.detail == "Operator session is invalid or expired"
    assert row.revoked_at is not None
    assert db.committed is True


def test_malformed_successful_refresh_response_revokes_session_safely(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            return _provider_response(200, body={"unexpected": "response"})

        def close(self):
            return None

    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert row.revoked_at is not None
    assert db.committed is True


def test_invalid_refreshed_jwt_revokes_session(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)

    def invalid_refreshed_token(token):
        if token == "access-token":
            raise ValueError("expired access token")
        raise ValueError("invalid refreshed JWT")

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            return _provider_response(200, body={
                "access_token": "invalid-new-access-token",
                "refresh_token": "rotated-refresh-token",
            })

        def close(self):
            return None

    monkeypatch.setattr(workos_auth, "_validate_access_token", invalid_refreshed_token)
    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert row.revoked_at is not None
    assert db.committed is True


def test_existing_session_remains_valid_for_active_provisioned_identity(monkeypatch):
    row = _operator_session_row()
    identity = _active_operator_identity()
    db = FakeDB(identity=identity, session_row=row)
    _install_session_db(monkeypatch, db)
    monkeypatch.setattr(workos_auth, "_validate_access_token", lambda _token: {
        "iss": row.issuer, "sub": row.subject, "sid": row.workos_session_id,
    })
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_args: pytest.fail("unexpected token refresh"))

    returned_row, claims = workos_auth._load_session(_session_request())

    assert returned_row.subject == row.subject
    assert claims["sub"] == "operator-1"
    assert row.revoked_at is None
    assert db.committed is True
    assert [query.column_descriptions[0]["entity"] for query in db.queries] == [
        OperatorSession, OperatorIdentity, OperatorSession, OperatorIdentity,
    ]
    assert db.queries[0]._for_update_arg is not None
    assert db.queries[2]._for_update_arg is not None
    assert len(db.executed) == 2
    assert "pg_advisory_xact_lock" in str(db.executed[0][0])


@pytest.mark.parametrize(
    ("identity", "reason"),
    [
        (_active_operator_identity(is_active=False), "deactivated"),
        (_active_operator_identity(is_active=False, revoked_at=datetime.now(timezone.utc)), "revoked"),
        (None, "missing"),
    ],
)
def test_existing_session_is_revoked_when_identity_is_not_active(identity, reason, monkeypatch):
    row = _operator_session_row()
    db = FakeDB(identity=identity, session_row=row)
    _install_session_db(monkeypatch, db)
    monkeypatch.setattr(workos_auth, "_validate_access_token", lambda *_args: pytest.fail("identity must be checked before token validation"))
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_args: pytest.fail("revoked identity must not refresh tokens"))

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert error.value.detail == "Operator session is invalid or expired"
    assert row.revoked_at is not None
    assert db.committed is True


def test_revoked_identity_does_not_attempt_workos_refresh(monkeypatch):
    row = _operator_session_row()
    identity = _active_operator_identity(is_active=False, revoked_at=datetime.now(timezone.utc))
    db = FakeDB(identity=identity, session_row=row)
    refresh_calls = []
    _install_session_db(monkeypatch, db)
    monkeypatch.setattr(workos_auth, "_validate_access_token", lambda *_args: pytest.fail("token validation must not run"))
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_args: refresh_calls.append(_args))

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert row.revoked_at is not None
    assert refresh_calls == []


def test_logout_revokes_local_session_before_best_effort_provider_call(monkeypatch):
    from pydantic import SecretStr

    csrf = "csrf-token"
    stored = SimpleNamespace(revoked_at=None, workos_session_id="workos-session-1")
    row = SimpleNamespace(
        csrf_hash=workos_auth._digest(csrf), issuer="https://issuer.example", subject="operator-1",
    )
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "allowed_origins", "https://sentinelx.example")
    monkeypatch.setattr(settings, "workos_api_key", SecretStr("server-only-key"))
    monkeypatch.setattr(workos_auth, "_load_session", lambda *_args, **_kwargs: (row, {}))
    database = FakeDB(session_row=stored)

    class SessionFactory:
        def begin(self):
            return database

    class FakeHttpResponse:
        def raise_for_status(self):
            return None

    class FakeHttpClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, headers, json):
            assert url.endswith("/user_management/sessions/revoke")
            assert headers["Authorization"] == "Bearer server-only-key"
            assert json["session_id"] == "workos-session-1"
            assert stored.revoked_at is not None
            return FakeHttpResponse()

        def close(self):
            return None

    monkeypatch.setattr(workos_auth, "SessionLocal", SessionFactory())
    monkeypatch.setattr(workos_auth.httpx, "Client", FakeHttpClient)
    request = Request({
        "type": "http", "method": "POST", "path": "/api/v1/operator/auth/logout",
        "headers": [
            (b"origin", b"https://sentinelx.example"), (b"x-csrf-token", csrf.encode()),
            (b"cookie", f"{workos_auth.SESSION_COOKIE}=opaque; {workos_auth.CSRF_COOKIE}={csrf}".encode()),
        ],
        "query_string": b"", "server": ("sentinelx.example", 443),
        "client": ("127.0.0.1", 1234), "scheme": "https", "http_version": "1.1",
        "app": auth_app(FakeRedis()),
    })
    response = workos_auth.logout(request, Response())
    assert response.status_code == 204
    assert stored.revoked_at is not None
    assert any(cookie.startswith("sentinelx_session=") and "Max-Age=0" in cookie for cookie in response.headers.getlist("set-cookie"))
