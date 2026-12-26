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
from jwt.exceptions import ExpiredSignatureError, PyJWKClientConnectionError, PyJWKClientError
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
        if _script == workos_auth.RESERVE_AUTH_STATE_SCRIPT:
            _, key, token, ttl = args
            if self.transaction in (None, "spent") or not self.set(key, token, nx=True, ex=ttl):
                return None
            original, self.transaction = self.transaction, "spent"
            return original
        if key_count == 2:
            _state_key, lock_key, token = args
            if self.locks.get(lock_key) == token:
                consumed = self.transaction is not None
                self.transaction = None
                del self.locks[lock_key]
                return int(consumed)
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


def test_https_origin_sets_secure_cookies_regardless_of_scheme_case(monkeypatch):
    monkeypatch.setattr(settings, "public_base_url", "HTTPS://sentinelx.example")
    assert workos_auth._cookie_secure() is True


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
    monkeypatch.setattr(settings, "operator_frontend_url", "http://localhost:5173")
    monkeypatch.setattr(settings, "operator_frontend_url", "http://localhost:5173")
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
        client.cookies.set(
            workos_auth.STATE_COOKIE,
            "victim-did-not-start-this-state",
            path="/api/v1/operator/auth/callback",
        )
        response = client.get("/api/v1/operator/auth/callback?code=code&state=attacker-state")
    assert response.status_code == 400
    assert redis.getdel_calls == 0


@pytest.mark.parametrize(
    "authentication_method", sorted(workos_auth.ALLOWED_AUTHENTICATION_METHODS)
)
def test_callback_creates_opaque_cookie_only_for_provisioned_identity(
    monkeypatch, authentication_method
):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "workos_client_id", "client_test")
    monkeypatch.setattr(settings, "workos_api_key", None)
    monkeypatch.setattr(settings, "public_base_url", "https://sentinelx.example")
    monkeypatch.setattr(settings, "operator_frontend_url", "http://localhost:5173")
    monkeypatch.setattr(settings, "operator_session_absolute_ttl_seconds", 3600)
    monkeypatch.setattr(workos_auth, "_fernet", lambda: FakeFernet())
    monkeypatch.setattr(
        workos_auth,
        "_validate_access_token",
        lambda _token, _nonce: {
            "iss": "https://issuer.example",
            "sub": "operator-1",
            "sid": "session-1",
        },
    )
    exchanged = {}

    def exchange(_path, fields):
        exchanged.update(fields)
        return {
            "access_token": "access-token",
            "refresh_token": "refresh-token",
            "authentication_method": authentication_method,
        }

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
    assert response.headers["location"] == "http://localhost:5173"
    assert "client_secret" not in exchanged
    cookies = response.headers.get_list("set-cookie")
    session_cookie = next(cookie for cookie in cookies if cookie.startswith("sentinelx_session="))
    csrf_cookie = next(cookie for cookie in cookies if cookie.startswith("sentinelx_csrf="))
    assert "HttpOnly" in session_cookie
    assert "HttpOnly" not in csrf_cookie
    assert "Secure" in session_cookie
    assert len(session_db.added) == 1
    assert session_db.added[0].subject == "operator-1"
    assert session_db.added[0].authentication_method == authentication_method
    assert session_db.added[0].auth_policy_version == workos_auth.AUTH_POLICY_VERSION
    assert session_db.added[0].cookie_hash != response.cookies[workos_auth.SESSION_COOKIE]
    assert redis.transaction is None


@pytest.mark.parametrize(
    "metadata",
    [
        {"authentication_method": "SSO"},
        {"authentication_method": "CrossAppAuth"},
        {"authentication_method": "ExternalAuth"},
        {"authentication_method": "MagicAuth"},
        {"authentication_method": "Impersonation"},
        {"authentication_method": "MigratedSession"},
        {},
        {"authentication_method": None},
        {"authentication_method": ""},
        {"authentication_method": "EmailCode"},
        {"authentication_method": "FutureWorkOSMethod"},
        {"authentication_method": 7},
    ],
    ids=[
        "sso",
        "cross-app",
        "external",
        "magic-auth",
        "impersonation",
        "migrated",
        "missing",
        "null",
        "blank",
        "undocumented-email-code",
        "unknown",
        "malformed-type",
    ],
)
def test_callback_rejects_unsupported_authentication_method_before_session_insert(
    monkeypatch, metadata
):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    redis = FakeRedis(transaction="nonce.verifier")
    exchanges = []

    def exchange(*_args):
        exchanges.append(1)
        return {"access_token": "access", "refresh_token": "refresh", **metadata}

    class NoSessionFactory:
        def __call__(self):
            pytest.fail("unsupported method must be rejected before identity lookup")

        def begin(self):
            pytest.fail("unsupported method must not insert a session")

    monkeypatch.setattr(workos_auth, "_workos_post", exchange)
    monkeypatch.setattr(workos_auth, "SessionLocal", NoSessionFactory())
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "state", path="/api/v1/operator/auth/callback")
        path = "/api/v1/operator/auth/callback?code=one-time-code&state=state"
        response = client.get(path)
        assert response.status_code == 401
        assert workos_auth.SESSION_COOKIE not in response.cookies
        redis.locks.clear()
        assert client.get(path).status_code == 400
    assert exchanges == [1]
    assert redis.transaction == "spent"


@pytest.mark.parametrize("impersonator", [{"email": "operator@example.test"}, []])
def test_callback_rejects_non_null_impersonator_before_session_insert(monkeypatch, impersonator):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    redis = FakeRedis(transaction="nonce.verifier")

    class NoSessionFactory:
        def __call__(self):
            pytest.fail("impersonated method must be rejected before identity lookup")

        def begin(self):
            pytest.fail("impersonated method must not insert a session")

    monkeypatch.setattr(
        workos_auth,
        "_workos_post",
        lambda *_args: {
            "access_token": "access",
            "refresh_token": "refresh",
            "authentication_method": "Password",
            "impersonator": impersonator,
        },
    )
    monkeypatch.setattr(workos_auth, "SessionLocal", NoSessionFactory())
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "state", path="/api/v1/operator/auth/callback")
        response = client.get("/api/v1/operator/auth/callback?code=code&state=state")
    assert response.status_code == 401
    assert workos_auth.SESSION_COOKIE not in response.cookies
    assert redis.transaction == "spent"


@pytest.mark.parametrize("response", [
    {"authentication_method": "Password"},
    {"authentication_method": "Password", "impersonator": None},
])
def test_callback_accepts_absent_or_null_impersonator_metadata(response):
    assert workos_auth._validate_authentication_response(response) == "Password"


def test_callback_transient_provider_failure_spends_state(monkeypatch):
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
        redis.locks.clear()  # Simulate lease expiration after an ambiguous exchange.
        assert client.get("/api/v1/operator/auth/callback?code=code&state=state").status_code == 400
    assert redis.transaction == "spent"


def test_callback_refuses_unprovisioned_identity(monkeypatch):
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "workos_client_id", "client_test")
    monkeypatch.setattr(settings, "workos_api_key", None)
    monkeypatch.setattr(settings, "public_base_url", "https://sentinelx.example")
    monkeypatch.setattr(settings, "operator_frontend_url", "http://localhost:5173")
    monkeypatch.setattr(settings, "operator_frontend_url", "http://localhost:5173")
    monkeypatch.setattr(settings, "operator_session_absolute_ttl_seconds", 3600)
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_args: {
        "access_token": "access", "refresh_token": "refresh",
        "authentication_method": "Password",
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
    row = _operator_session_row()
    row.csrf_hash = workos_auth._digest(csrf)
    _install_session_db(monkeypatch, FakeDB(_active_operator_identity(), row))
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    monkeypatch.setattr(settings, "allowed_origins", "https://sentinelx.example")
    monkeypatch.setattr(workos_auth, "_validate_access_token", lambda *_: audience_claims())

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
        if token == "access-token":
            raise workos_auth._VerifiedExpiry(audience_claims())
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
        "exp": int(datetime.now(timezone.utc).timestamp()) + 300,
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
            raise workos_auth._VerifiedExpiry(audience_claims())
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
    assert row.access_token_encrypted == "encrypted:new-access-token"
    assert row.refresh_token_encrypted == "encrypted:rotated-refresh-token"
    assert (row.access_token_encrypted, row.refresh_token_encrypted) != old_tokens
    assert db.committed is True
    assert len(refresh_requests) == 1


def test_non_connection_jwks_error_remains_terminal(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)

    def validate(token):
        if token == "access-token":
            raise workos_auth._VerifiedExpiry(audience_claims())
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
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/api/v1/operator/auth/session",
            "headers": [(b"cookie", b"sentinelx_session=opaque")],
            "query_string": b"",
            "server": ("sentinelx.example", 443),
            "client": ("127.0.0.1", 1234),
            "scheme": "https",
            "http_version": "1.1",
            "app": auth_app(FakeRedis()),
        }
    )


def _active_operator_identity(*, is_active=True, revoked_at=None):
    return OperatorIdentity(
        operator_id=uuid4(),
        issuer="https://issuer.example",
        subject="operator-1",
        is_active=is_active,
        revoked_at=revoked_at,
    )


def _operator_session_row():
    now = datetime.now(timezone.utc)
    return OperatorSession(
        session_id=uuid4(),
        cookie_hash=workos_auth._digest("opaque"),
        issuer="https://issuer.example",
        subject="operator-1",
        workos_session_id="session-1",
        authentication_method="Password",
        auth_policy_version=workos_auth.AUTH_POLICY_VERSION,
        access_token_encrypted="encrypted:access-token",
        refresh_token_encrypted="encrypted:refresh-token",
        csrf_hash=workos_auth._digest("csrf"),
        created_at=now,
        last_seen_at=now,
        expires_at=now + timedelta(minutes=5),
        revoked_at=None,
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
            raise workos_auth._VerifiedExpiry(audience_claims())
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


@pytest.mark.parametrize(
    "policy_version,method",
    [
        (None, None),
        ("old-policy", "Password"),
        (workos_auth.AUTH_POLICY_VERSION, "MagicAuth"),
    ],
)
def test_legacy_or_unsupported_session_is_rejected_before_refresh(
    monkeypatch, policy_version, method
):
    row = _operator_session_row()
    row.auth_policy_version = policy_version
    row.authentication_method = method
    db = FakeDB(identity=_active_operator_identity(), session_row=row)
    _install_session_db(monkeypatch, db)
    refresh_calls = []
    monkeypatch.setattr(
        workos_auth,
        "_validate_access_token",
        lambda *_: pytest.fail("ineligible session token must not be validated"),
    )
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_args: refresh_calls.append(1))

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 401
    assert row.revoked_at is not None
    assert refresh_calls == []
    assert db.committed is True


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
            return _provider_response(
                200,
                body={
                    "access_token": "new-access-token",
                    "refresh_token": "rotated-refresh-token",
                },
            )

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
    assert row.authentication_method == "Password"
    assert row.auth_policy_version == workos_auth.AUTH_POLICY_VERSION
    assert db.committed is True
    assert len(calls) == 1
    assert calls[0][0].endswith("/authenticate")
    assert calls[0][1]["grant_type"] == "refresh_token"
    assert clients[0].closed is True


def test_concurrent_policy_invalidation_cannot_be_upgraded_by_refresh(monkeypatch):
    row, _db = _setup_refresh_session(monkeypatch)
    request = _session_request()
    redis = FakeRedis()
    request.app.state.redis_client = redis
    original_access = row.access_token_encrypted
    original_refresh = row.refresh_token_encrypted

    def invalidate_during_provider_call(*_args):
        row.auth_policy_version = "old-policy"
        return {"access_token": "new-access", "refresh_token": "new-refresh"}

    monkeypatch.setattr(workos_auth, "_workos_post", invalidate_during_provider_call)
    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(request)

    assert error.value.status_code == 401
    assert row.revoked_at is not None
    assert row.access_token_encrypted == original_access
    assert row.refresh_token_encrypted == original_refresh
    assert row.authentication_method == "Password"
    assert row.auth_policy_version == "old-policy"
    assert redis.locks == {}


def test_refresh_lease_is_held_until_rotated_tokens_are_committed(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)
    redis = FakeRedis()
    request = _session_request()
    request.app.state.redis_client = redis
    events = []

    original_finalize = workos_auth._finalize_session

    def tracked_finalize(*args, **kwargs):
        events.append(("finalize", bool(redis.locks)))
        result = original_finalize(*args, **kwargs)
        events.append(("committed", db.committed))
        return result

    def release(script, key_count, lock_key, lock_token):
        events.append(("release", bool(redis.locks)))
        return FakeRedis.eval(redis, script, key_count, lock_key, lock_token)

    monkeypatch.setattr(workos_auth, "_finalize_session", tracked_finalize)
    monkeypatch.setattr(redis, "eval", release)
    monkeypatch.setattr(
        workos_auth,
        "_workos_post",
        lambda *_args: {
            "access_token": "new-access-token",
            "refresh_token": "rotated-refresh-token",
        },
    )

    workos_auth._load_session(request)

    assert events == [
        ("finalize", True),
        ("committed", True),
        ("release", True),
    ]
    assert row.refresh_token_encrypted == "encrypted:rotated-refresh-token"
    assert redis.locks == {}

def test_jwks_failure_after_refresh_preserves_rotated_tokens(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)
    calls = []

    def validate(token):
        if token == "access-token":
            raise workos_auth._VerifiedExpiry(audience_claims())
        raise PyJWKClientConnectionError("JWKS temporarily unavailable")

    class ProviderClient:
        def __init__(self, **_kwargs):
            pass

        def post(self, url, *, data):
            calls.append((url, data))
            return _provider_response(200, body={
                "access_token": "new-access-token",
                "refresh_token": "rotated-refresh-token",
            })

        def close(self):
            pass

    monkeypatch.setattr(workos_auth, "_validate_access_token", validate)
    monkeypatch.setattr(workos_auth.httpx, "Client", ProviderClient)

    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())

    assert error.value.status_code == 503
    assert row.revoked_at is None
    assert row.access_token_encrypted == "encrypted:new-access-token"
    assert row.refresh_token_encrypted == "encrypted:rotated-refresh-token"
    assert db.committed is True
    assert len(calls) == 1


def test_refresh_sid_mismatch_revokes_without_rotating_session_state(monkeypatch):
    row, db = _setup_refresh_session(monkeypatch)
    original_session_id = row.workos_session_id
    original_tokens = (row.access_token_encrypted, row.refresh_token_encrypted)

    def mismatched_session_claims(token):
        if token == "access-token":
            raise workos_auth._VerifiedExpiry(audience_claims())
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
            raise workos_auth._VerifiedExpiry(audience_claims())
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
    stored = SimpleNamespace(session_id=uuid4(), revoked_at=None, workos_session_id="workos-session-1", csrf_hash=workos_auth._digest(csrf))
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
    assert stored.refresh_token_encrypted == "revocation-complete"
    assert any(cookie.startswith("sentinelx_session=") and "Max-Age=0" in cookie for cookie in response.headers.getlist("set-cookie"))

@pytest.mark.parametrize("failure", ["lease", "expired", "redis"])
def test_callback_cannot_create_session_after_state_loss(monkeypatch, failure):
    redis = FakeRedis(transaction="nonce.verifier")
    db = FakeDB(identity=_active_operator_identity())
    monkeypatch.setattr(settings, "operator_auth_enabled", True)

    class Factory:
        def __call__(self):
            return db

        def begin(self):
            pytest.fail("must not start session insert")

    monkeypatch.setattr(workos_auth, "SessionLocal", Factory())

    def exchange(*_args):
        if failure == "lease":
            redis.locks.clear()
        elif failure == "expired":
            redis.transaction = None
        else:
            def unavailable(*_args):
                raise ConnectionError
            redis.eval = unavailable
        return {
            "access_token": "access", "refresh_token": "refresh",
            "authentication_method": "Password",
        }

    monkeypatch.setattr(workos_auth, "_workos_post", exchange)
    monkeypatch.setattr(workos_auth, "_validate_access_token", lambda *_: audience_claims())
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "test-state")
        response = client.get("/api/v1/operator/auth/callback?code=test&state=test-state")
    assert response.status_code == (503 if failure == "redis" else 400)
    assert workos_auth.SESSION_COOKIE not in response.cookies


@pytest.mark.parametrize("failure", [ValueError, PyJWKClientError])
def test_invalid_stored_access_token_cannot_trigger_refresh(monkeypatch, failure):
    row, db = _setup_refresh_session(monkeypatch)

    def invalid(_token):
        raise failure("invalid token")

    monkeypatch.setattr(workos_auth, "_validate_access_token", invalid)
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_: pytest.fail("unexpected refresh"))
    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())
    assert error.value.status_code == 401
    assert db.committed and row.revoked_at is not None


@pytest.mark.parametrize("csrf,expected", [("csrf", 204), ("wrong", 403)])
def test_logout_during_provider_outage_still_requires_csrf(monkeypatch, csrf, expected):
    row, db = _setup_refresh_session(monkeypatch)
    monkeypatch.setattr(settings, "allowed_origins", "https://sentinelx.example")
    monkeypatch.setattr(workos_auth, "_load_session", lambda *_: pytest.fail("provider-dependent logout"))
    def offline(**_kwargs):
        raise httpx.ConnectError("unavailable")

    monkeypatch.setattr(workos_auth.httpx, "Client", offline)
    request = Request({
        "type": "http", "method": "POST", "headers": [
            (b"cookie", b"sentinelx_session=opaque; sentinelx_csrf=csrf"),
            (b"origin", b"https://sentinelx.example"), (b"x-csrf-token", csrf.encode()),
        ],
    })
    if expected == 403:
        with pytest.raises(HTTPException) as error:
            workos_auth.logout(request, Response())
        assert error.value.status_code == expected
        assert row.revoked_at is None
    else:
        assert workos_auth.logout(request, Response()).status_code == expected
        assert db.committed and row.revoked_at is not None


@pytest.mark.parametrize("rotate", [True, False])
def test_terminal_failure_after_refresh_lease_expiry_is_snapshot_specific(monkeypatch, rotate):
    row, db = _setup_refresh_session(monkeypatch)

    def fail_after_other_writer(_path, _fields):
        assert not db.in_transaction
        if rotate:
            row.access_token_encrypted = "encrypted:new"
            row.refresh_token_encrypted = "encrypted:next"
        raise workos_auth.WorkOSTerminalError()

    monkeypatch.setattr(workos_auth, "_workos_post", fail_after_other_writer)
    with pytest.raises(HTTPException) as error:
        workos_auth._load_session(_session_request())
    assert error.value.status_code == 401
    assert (row.revoked_at is None) == rotate
    assert db.committed and db.queries[-1]._for_update_arg is not None
    if rotate:
        assert (row.access_token_encrypted, row.refresh_token_encrypted) == ("encrypted:new", "encrypted:next")


def test_expiration_exception_alone_never_authorizes_refresh(monkeypatch):
    row, _ = _setup_refresh_session(monkeypatch)

    def expired(_token):
        raise ExpiredSignatureError()

    monkeypatch.setattr(workos_auth, "_validate_access_token", expired)
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_: pytest.fail("unexpected refresh"))
    with pytest.raises(HTTPException) as exc:
        workos_auth._load_session(_session_request())
    assert exc.value.status_code == 401 and row.revoked_at


def test_signed_expired_jwts_require_every_binding_before_refresh(monkeypatch):
    import jwt
    from cryptography.hazmat.primitives.asymmetric import rsa

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    client = SimpleNamespace(get_signing_key_from_jwt=lambda _: SimpleNamespace(key=key.public_key()))
    monkeypatch.setattr(workos_auth, "_cached_jwks_client", lambda *_: client)
    monkeypatch.setattr(settings, "operator_auth_issuer", "https://issuer.example")
    monkeypatch.setattr(settings, "operator_auth_audience", "sentinelx-control-center")
    monkeypatch.setattr(settings, "workos_client_id", "client-1")
    monkeypatch.setattr(settings, "operator_auth_allowed_algorithms", "RS256")
    expired = audience_claims(exp=2)
    valid = jwt.encode(audience_claims(), key, algorithm="RS256")
    calls = []

    def refresh(*_):
        calls.append(1)
        return {"access_token": valid, "refresh_token": "next"}

    monkeypatch.setattr(workos_auth, "_workos_post", refresh)
    invalid = ["malformed", jwt.encode(expired, other, algorithm="RS256")]
    for field in expired:
        invalid.append(jwt.encode({k: v for k, v in expired.items() if k != field}, key, algorithm="RS256"))
        invalid.append(jwt.encode({**expired, field: "wrong"}, key, algorithm="RS256"))
    for token in invalid:
        row = _operator_session_row()
        row.access_token_encrypted = "encrypted:" + token
        _install_session_db(monkeypatch, FakeDB(_active_operator_identity(), row))
        with pytest.raises(HTTPException) as error:
            workos_auth._load_session(_session_request())
        assert error.value.status_code == 401 and row.revoked_at and not calls

    row = _operator_session_row()
    row.access_token_encrypted = "encrypted:" + jwt.encode(expired, key, algorithm="RS256")
    _install_session_db(monkeypatch, FakeDB(_active_operator_identity(), row))
    assert workos_auth._load_session(_session_request())[1]["sub"] == row.subject
    assert calls == [1] and row.revoked_at is None


@pytest.mark.parametrize("origin,csrf", [("https://other.example", "csrf"), ("https://app.example", "bad")])
def test_rejected_csrf_precedes_refresh_and_activity(monkeypatch, origin, csrf):
    row, db = _setup_refresh_session(monkeypatch)
    before = (row.last_seen_at, row.access_token_encrypted, row.refresh_token_encrypted)
    monkeypatch.setattr(settings, "allowed_origins", "https://app.example")
    monkeypatch.setattr(workos_auth, "_stored_access_claims", lambda *_: pytest.fail("token used before CSRF"))
    monkeypatch.setattr(workos_auth, "_workos_post", lambda *_: pytest.fail("unexpected refresh"))
    request = Request({"type": "http", "method": "POST", "headers": [
        (b"origin", origin.encode()), (b"x-csrf-token", csrf.encode()),
        (b"cookie", b"sentinelx_session=opaque; sentinelx_csrf=csrf"),
    ]})
    with pytest.raises(HTTPException) as exc:
        workos_auth.authenticate_browser_request(request)
    assert exc.value.status_code == 403 and not db.executed
    assert before == (row.last_seen_at, row.access_token_encrypted, row.refresh_token_encrypted)
    assert row.revoked_at is None


def test_legacy_and_versioned_session_encryption_rotation(monkeypatch):
    import base64
    import hashlib
    from cryptography.fernet import Fernet, InvalidToken
    from pydantic import SecretStr

    old, new = "o" * 48, "n" * 48
    legacy = Fernet(base64.urlsafe_b64encode(hashlib.sha256(old.encode()).digest())).encrypt(b"sample")
    monkeypatch.setattr(settings, "workos_cookie_password", SecretStr(old))
    monkeypatch.setattr(settings, "workos_previous_cookie_password", None)
    first = workos_auth._fernet().encrypt(b"sample")
    monkeypatch.setattr(settings, "workos_cookie_password", SecretStr(new))
    monkeypatch.setattr(settings, "workos_previous_cookie_password", SecretStr(old))
    ring = workos_auth._fernet()
    assert ring.decrypt(first) == ring.decrypt(legacy) == b"sample"
    current = ring.encrypt(b"sample")
    assert current.split(b".")[1] != first.split(b".")[1]
    monkeypatch.setattr(settings, "workos_previous_cookie_password", None)
    retired = workos_auth._fernet()
    assert retired.decrypt(current) == b"sample"
    for bad in (legacy, first, b"v1..bad", b"v0." + current, b"v1.unknown." + current.split(b".")[2]):
        with pytest.raises(InvalidToken):
            retired.decrypt(bad)


def test_callback_timeout_is_not_retried_even_after_lease_loss(monkeypatch):
    redis = FakeRedis(transaction="nonce.verifier")
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    calls = []

    class TimeoutClient:
        def __init__(self, **kwargs):
            pass

        def post(self, *_args, **_kwargs):
            calls.append(1)
            raise httpx.ReadTimeout("uncertain")

        def close(self):
            pass

    monkeypatch.setattr(workos_auth.httpx, "Client", TimeoutClient)
    monkeypatch.setattr(workos_auth, "SessionLocal", lambda: pytest.fail("unexpected session"))
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "state")
        for expected in (503, 400):
            response = client.get("/api/v1/operator/auth/callback?code=code&state=state")
            assert response.status_code == expected
            assert workos_auth.SESSION_COOKIE not in response.cookies
            redis.locks.clear()
    assert calls == [1]


@pytest.fixture
def logout_store(monkeypatch):
    from sqlalchemy import MetaData, create_engine
    from sqlalchemy.orm import sessionmaker
    from src.operators import revocations

    clock = SimpleNamespace(now=1000)
    monkeypatch.setattr(revocations, "time", SimpleNamespace(time=lambda: clock.now))
    engine = create_engine("sqlite://")
    try:
        with engine.begin() as conn:
            conn.connection.driver_connection.create_collation("C", lambda a, b: (a > b) - (a < b))
            table = OperatorSession.__table__.to_metadata(MetaData())
            # SQLite does not accept the PostgreSQL DEFAULT now() syntax.
            table.c.created_at.server_default = table.c.last_seen_at.server_default = None
            table.create(conn)
        sessions = sessionmaker(bind=engine)
        row = _operator_session_row()
        local_id = row.session_id
        with sessions.begin() as db:
            db.add(row)
            revocations.queue_logout(row, datetime.now(timezone.utc))
        yield sessions, local_id, clock
    finally:
        engine.dispose()


def test_logout_retry_is_durable_bounded_and_sanitized(logout_store, monkeypatch, caplog):
    from src.operators import revocations

    sessions, local_id, clock = logout_store
    calls = []

    def offline(_):
        with sessions() as db:
            saved = db.get(OperatorSession, local_id)
            assert saved.revoked_at and saved.access_token_encrypted == "revoked"
            assert saved.refresh_token_encrypted.startswith(revocations.PREFIX)
        calls.append(clock.now)
        raise httpx.ReadTimeout("sensitive-provider-error")

    monkeypatch.setattr(revocations, "_send", offline)
    for attempt in range(revocations.MAX_ATTEMPTS):
        assert revocations.deliver_one(sessions)
        assert not revocations.deliver_one(sessions)
        clock.now += min(30 * 2**attempt, 600)
    assert not revocations.deliver_one(sessions)
    assert calls == [1000, 1030, 1090, 1210, 1450, 1930]
    with sessions() as db:
        assert db.get(OperatorSession, local_id).refresh_token_encrypted == "revocation-failed"
    assert "manual review" in caplog.text
    assert "sensitive-provider-error" not in caplog.text and "session-1" not in caplog.text


def test_logout_retry_fences_stale_completion_after_lease_expiry(logout_store, monkeypatch):
    from src.operators import revocations

    sessions, local_id, clock = logout_store
    calls = []

    def send(provider_id):
        calls.append(provider_id)
        if len(calls) == 1:
            assert not revocations.deliver_one(sessions)
            clock.now += revocations.LEASE_SECONDS
            assert revocations.deliver_one(sessions)
            raise httpx.ReadTimeout("old attempt")

    monkeypatch.setattr(revocations, "_send", send)
    assert revocations.deliver_one(sessions)
    assert calls == ["session-1", "session-1"]
    with sessions() as db:
        row = db.get(OperatorSession, local_id)
        assert row.revoked_at and row.refresh_token_encrypted == "revocation-complete"
    clock.now += 600
    assert not revocations.deliver_one(sessions)


def test_redis_callback_state_is_spent_before_exchange_and_cannot_be_reacquired():
    import os
    from redis import Redis

    url = os.getenv("TEST_REDIS_URL")
    if not url:
        pytest.skip("requires disposable TEST_REDIS_URL on Redis DB 15")
    parsed = urlparse(url)
    if parsed.path != "/15" or parsed.query or parsed.fragment or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}:
        pytest.fail("requires disposable loopback Redis DB 15 without URL overrides")
    state = uuid4().hex
    key = workos_auth._state_key(state)
    with Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2) as redis:
        assert redis.set(key, "nonce.verifier", nx=True, ex=60)
        try:
            transaction, token = workos_auth._reserve_state(redis, state)
            assert transaction == "nonce.verifier" and 0 < redis.ttl(key) <= 60
            assert workos_auth._reserve_state(redis, state) is None
            assert not workos_auth._finish_state(redis, state, "wrong")
            assert workos_auth._finish_state(redis, state, token)
            assert workos_auth._reserve_state(redis, state) is None
        finally:
            redis.delete(key, f"{key}:processing")


def test_live_redis_rejected_auth_method_spends_callback_state(monkeypatch):
    import os
    from redis import Redis

    url = os.getenv("TEST_REDIS_URL")
    if not url:
        pytest.skip("requires TEST_REDIS_URL for disposable Redis DB 15")
    parsed = urlparse(url)
    if (
        parsed.path != "/15" or parsed.query or parsed.fragment
        or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
    ):
        pytest.fail("requires loopback TEST_REDIS_URL on Redis DB 15 without URL overrides")

    state = f"mfa-rejected-{uuid4().hex}"
    key = workos_auth._state_key(state)
    exchanges = []
    monkeypatch.setattr(settings, "operator_auth_enabled", True)

    def exchange(*_args):
        exchanges.append(1)
        return {
            "access_token": "test-access", "refresh_token": "test-refresh",
            "authentication_method": "SSO",
        }

    class NoSessionFactory:
        def __call__(self):
            pytest.fail("rejected method must not look up an identity")

        def begin(self):
            pytest.fail("rejected method must not insert a session")

    monkeypatch.setattr(workos_auth, "_workos_post", exchange)
    monkeypatch.setattr(workos_auth, "SessionLocal", NoSessionFactory())
    with Redis.from_url(url, socket_timeout=2, socket_connect_timeout=2) as redis:
        assert redis.set(key, "nonce.verifier", nx=True, ex=60)
        try:
            with TestClient(auth_app(redis)) as client:
                client.cookies.set(workos_auth.STATE_COOKIE, state, path="/api/v1/operator/auth/callback")
                path = f"/api/v1/operator/auth/callback?code=one-time-code&state={state}"
                response = client.get(path)
                assert response.status_code == 401
                assert workos_auth.SESSION_COOKIE not in response.cookies
                assert redis.get(key) in {b"spent", "spent"}
                assert client.get(path).status_code == 400
            assert exchanges == [1]
        finally:
            redis.delete(key, f"{key}:processing")


@pytest.mark.parametrize("failure,status", [
    ("network", 503), ("timeout", 503), (408, 503), (429, 503),
    (500, 503), (502, 503), (503, 503), (599, 503), (400, 401), (401, 401), (403, 401),
])
def test_callback_provider_classification_and_no_code_replay(monkeypatch, caplog, failure, status):
    redis = FakeRedis(transaction="nonce.verifier")
    monkeypatch.setattr(settings, "operator_auth_enabled", True)
    calls = []

    def exchange(self, url, *, data):
        calls.append(1)
        assert redis.transaction == "spent"
        if failure == "network":
            raise httpx.ConnectError("private-provider-error")
        if failure == "timeout":
            raise httpx.ReadTimeout("private-provider-error")
        return _provider_response(failure, body={"error": "private-provider-error"})

    monkeypatch.setattr(workos_auth.httpx.Client, "post", exchange)
    with TestClient(auth_app(redis)) as client:
        client.cookies.set(workos_auth.STATE_COOKIE, "state")
        path = "/api/v1/operator/auth/callback?code=code&state=state"
        response = client.get(path)
        assert response.status_code == status
        if status == 503:
            assert "Start a new login" in response.json()["detail"]
        assert "private-provider-error" not in response.text + caplog.text
        assert workos_auth.SESSION_COOKIE not in response.cookies
        redis.locks.clear()
        assert client.get(path).status_code == 400
    assert calls == [1]
