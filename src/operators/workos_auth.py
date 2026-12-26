"""Fail-closed WorkOS AuthKit authorization-code and opaque-session BFF routes.

External WorkOS calls use documented AuthKit endpoints. All browser-facing session
state is opaque; provider access/refresh tokens are encrypted in PostgreSQL.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
from functools import lru_cache
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from urllib.parse import urlencode, urlsplit
from uuid import uuid4

import httpx
from fastapi import APIRouter, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from jwt.exceptions import ExpiredSignatureError, PyJWKClientConnectionError
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from src.core.config import OPERATOR_JWT_ALGORITHMS, settings
from src.db.models import OperatorIdentity, OperatorSession
from src.operators.provisioning import lock_operator_identity
from src.operators.session_keys import SessionKeys
from src.operators.revocations import queue_logout, deliver_one
from src.db.session import SessionLocal

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/operator/auth", tags=["operator-auth"])
SESSION_COOKIE = "sentinelx_session"
CSRF_COOKIE = "sentinelx_csrf"
STATE_COOKIE = "sentinelx_auth_state"
STATE_TTL = 300
STATE_LOCK_TTL = 30
SESSION_REFRESH_LOCK_TTL = 30
AUTH_POLICY_VERSION = "authkit-method-allowlist-v1"
ALLOWED_AUTHENTICATION_METHODS = frozenset(
    {
        "Password",
        "Passkey",
        "AppleOAuth",
        "BitbucketOAuth",
        "GitHubOAuth",
        "GitLabOAuth",
        "GoogleOAuth",
        "IntuitOAuth",
        "LinkedInOAuth",
        "MicrosoftOAuth",
        "SalesforceOAuth",
        "SlackOAuth",
        "VercelMarketplaceOAuth",
        "VercelOAuth",
        "XeroOAuth",
    }
)
RELEASE_REDIS_LOCK_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
  return redis.call('DEL', KEYS[1])
end
return 0
"""
RESERVE_AUTH_STATE_SCRIPT = """
local transaction = redis.call('GET', KEYS[1])
if not transaction or transaction == 'spent' then return false end
if not redis.call('SET', KEYS[2], ARGV[1], 'NX', 'EX', ARGV[2]) then return false end
redis.call('SET', KEYS[1], 'spent', 'KEEPTTL')
return transaction
"""
CONSUME_AUTH_STATE_SCRIPT = """
if redis.call('GET', KEYS[2]) == ARGV[1] and redis.call('GET', KEYS[1]) == 'spent' then
  local consumed = redis.call('DEL', KEYS[1])
  redis.call('DEL', KEYS[2])
  return consumed
end
return 0
"""


class WorkOSProviderError(Exception):
    """Base class for sanitized WorkOS authentication failures."""


class WorkOSTransientError(WorkOSProviderError):
    """A provider failure that may succeed on a later request."""


class WorkOSTerminalError(WorkOSProviderError):
    """A permanent provider rejection or malformed successful response."""


def _enabled() -> None:
    if settings.app_env not in {"dev", "development", "staging"} or not settings.operator_auth_enabled:
        raise HTTPException(status_code=503, detail="Operator authentication is not configured")


def _fernet():
    if settings.workos_cookie_password is None:
        raise RuntimeError("WorkOS session encryption is not configured")
    previous = settings.workos_previous_cookie_password
    return SessionKeys(settings.workos_cookie_password.get_secret_value(),
                       previous.get_secret_value() if previous else "")


def _digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def _cookie_secure() -> bool:
    return bool(settings.public_base_url and urlsplit(settings.public_base_url).scheme == "https")


def _set_cookies(response: Response, session_cookie: str, csrf_token: str, max_age: int) -> None:
    common = {"secure": _cookie_secure(), "samesite": "lax", "path": "/", "max_age": max_age}
    response.set_cookie(SESSION_COOKIE, session_cookie, httponly=True, **common)
    response.set_cookie(CSRF_COOKIE, csrf_token, httponly=False, samesite="strict", **{k:v for k,v in common.items() if k != "samesite"})


def _clear_cookies(response: Response) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", secure=_cookie_secure(), httponly=True, samesite="lax")
    response.delete_cookie(CSRF_COOKIE, path="/", secure=_cookie_secure(), httponly=False, samesite="strict")


class _VerifiedExpiry(ExpiredSignatureError):
    """Raised only after signature and all non-expiration checks succeed."""

    def __init__(self, claims):
        super().__init__("Expired operator access token")
        self.binding = claims["iss"], claims["sub"], claims["sid"]


def _validate_access_token(token: str, nonce: str | None = None) -> dict:
    import jwt
    from jwt import PyJWKClient

    audience = settings.operator_auth_audience
    if audience is None or not audience.strip():
        raise ValueError("operator authentication audience is not configured")
    allowed = [item.strip() for item in settings.operator_auth_allowed_algorithms.split(",") if item.strip()]
    if not allowed or any(item not in OPERATOR_JWT_ALGORITHMS for item in allowed):
        raise ValueError("unsupported configured JWT algorithm")
    signing_key = _cached_jwks_client(settings.operator_auth_jwks_url, PyJWKClient).get_signing_key_from_jwt(token)
    claims = jwt.decode(
        token,
        signing_key.key,
        algorithms=allowed,
        issuer=settings.operator_auth_issuer,
        audience=audience,
        options={"verify_exp": False, "verify_aud": True, "require": ["iss", "sub", "sid", "client_id", "aud", "exp", "iat"]},
        leeway=0,
    )
    if claims.get("client_id") != settings.workos_client_id:
        raise ValueError("WorkOS client binding did not match")
    if any(not isinstance(claims.get(k), str) or not claims[k].strip() for k in ("sub", "sid")):
        raise ValueError("required AuthKit identity/session claims are absent")
    # AuthKit access tokens do not promise an OIDC nonce claim; when the provider
    # supplies one, bind it to the one-time login transaction.
    if (
        nonce is not None
        and claims.get("nonce") is not None
        and not hmac.compare_digest(claims["nonce"], nonce)
    ):
        raise ValueError("WorkOS nonce did not match")
    # PyJWT normally checks expiration before issuer and audience.
    if (
        type(claims["exp"]) is not int
        or type(claims["iat"]) is not int
        or claims["exp"] <= claims["iat"]
    ):
        raise ValueError("Invalid token lifetime")
    if claims["exp"] <= datetime.now(timezone.utc).timestamp():
        raise _VerifiedExpiry(claims)
    return claims


def _validate_authentication_response(response: dict) -> str:
    """Filter documented exchange methods; this is not an MFA proof."""
    method = response.get("authentication_method")
    if not isinstance(method, str) or method not in ALLOWED_AUTHENTICATION_METHODS:
        raise WorkOSTerminalError("WorkOS authentication method is not allowed")
    if response.get("impersonator") is not None:
        raise WorkOSTerminalError("WorkOS impersonated sessions are not allowed")
    return method


def _session_policy_is_current(row: OperatorSession) -> bool:
    return (
        row.auth_policy_version == AUTH_POLICY_VERSION
        and row.authentication_method in ALLOWED_AUTHENTICATION_METHODS
    )


@lru_cache(maxsize=8)
def _cached_jwks_client(url: str, client_type):
    # PyJWKClient caches its JWKS set for 5 minutes and refreshes on a key miss,
    # allowing routine requests to survive short JWKS outages and key rotation.
    return client_type(url, timeout=5, cache_jwk_set=True, lifespan=300)


def _workos_post(path: str, fields: dict[str, str]) -> dict:
    client = None
    try:
        client = httpx.Client(timeout=httpx.Timeout(5.0, connect=2.0), follow_redirects=False)
        response = client.post(f"https://api.workos.com/user_management/{path}", data=fields)
        response.raise_for_status()
        body = response.json()
    except httpx.TimeoutException:
        raise WorkOSTransientError("WorkOS is temporarily unavailable") from None
    except httpx.TransportError:
        raise WorkOSTransientError("WorkOS is temporarily unavailable") from None
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code in {408, 429} or exc.response.status_code >= 500:
            raise WorkOSTransientError("WorkOS is temporarily unavailable") from None
        raise WorkOSTerminalError("WorkOS rejected the authentication request") from None
    except (ValueError, UnicodeDecodeError):
        raise WorkOSTerminalError("WorkOS returned an invalid authentication response") from None
    finally:
        if client is not None:
            client.close()
    if (
        not isinstance(body, dict)
        or not isinstance(body.get("access_token"), str)
        or not body["access_token"]
        or not isinstance(body.get("refresh_token"), str)
        or not body["refresh_token"]
    ):
        raise WorkOSTerminalError("WorkOS returned an invalid authentication response")
    return body


def _redis(request: Request):
    client = getattr(request.app.state, "redis_client", None)
    if client is None:
        raise HTTPException(status_code=503, detail="Authentication state storage is unavailable")
    return client


def _state_key(state: str) -> str:
    return f"sentinelx:auth:state:{state}"


def _reserve_state(redis, state: str) -> tuple[str, str] | None:
    lock_token = secrets.token_urlsafe(32)
    lock_key = f"{_state_key(state)}:processing"
    try:
        transaction = redis.eval(RESERVE_AUTH_STATE_SCRIPT, 2, _state_key(state), lock_key, lock_token, STATE_LOCK_TTL)
        if isinstance(transaction, bytes):
            transaction = transaction.decode()
        if not transaction:
            return None
        return transaction, lock_token
    except Exception:
        raise HTTPException(status_code=503, detail="Authentication state is unavailable") from None


def _finish_state(redis, state: str, lock_token: str) -> bool:
    key = _state_key(state)
    try:
        return redis.eval(CONSUME_AUTH_STATE_SCRIPT, 2, key, f"{key}:processing", lock_token) == 1
    except Exception:
        raise HTTPException(status_code=503, detail="Authentication could not be confirmed. Start a new login.") from None


@router.get("/login")
def login(request: Request):
    _enabled()
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    redis = _redis(request)
    try:
        redis.setex(f"sentinelx:auth:state:{state}", STATE_TTL, f"{nonce}.{verifier}")
    except Exception:
        raise HTTPException(status_code=503, detail="Authentication state is unavailable") from None
    query = urlencode({
        "response_type": "code", "client_id": settings.workos_client_id,
        "redirect_uri": settings.workos_redirect_uri, "provider": "authkit",
        "state": state, "nonce": nonce, "code_challenge": challenge,
        "code_challenge_method": "S256",
    })
    response = RedirectResponse(f"https://api.workos.com/user_management/authorize?{query}", status_code=302)
    response.set_cookie(
        STATE_COOKIE, state, httponly=True, secure=_cookie_secure(), samesite="lax",
        path="/api/v1/operator/auth/callback", max_age=STATE_TTL,
    )
    return response


@router.get("/callback")
def callback(request: Request, code: str | None = None, state: str | None = None, error: str | None = None):
    _enabled()
    if error or not code or not state or len(code) > 4096 or len(state) > 256:
        raise HTTPException(status_code=400, detail="Authentication callback is invalid")
    browser_state = request.cookies.get(STATE_COOKIE, "")
    if (
        not browser_state
        or not state.isascii()
        or not browser_state.isascii()
        or not hmac.compare_digest(browser_state, state)
    ):
        raise HTTPException(status_code=400, detail="Authentication callback state is invalid")
    redis = _redis(request)
    reserved = _reserve_state(redis, state)
    if reserved is None:
        raise HTTPException(
            status_code=400, detail="Authentication state is invalid or expired. Start a new login."
        )
    transaction, lock_token = reserved
    try:
        nonce, verifier = transaction.split(".", 1)
        if not nonce or not verifier or "." in verifier:
            raise ValueError("Invalid login transaction")
        fields = {
            "grant_type": "authorization_code",
            "client_id": settings.workos_client_id,
            "code": code,
            "code_verifier": verifier,
        }
        tokens = _workos_post("authenticate", fields)
        authentication_method = _validate_authentication_response(tokens)
        access_token = tokens["access_token"]
        claims = _validate_access_token(access_token, nonce)
        with SessionLocal() as db:
            identity = db.scalar(
                select(OperatorIdentity).where(
                    OperatorIdentity.issuer == claims["iss"],
                    OperatorIdentity.subject == claims["sub"],
                    OperatorIdentity.is_active.is_(True),
                    OperatorIdentity.revoked_at.is_(None),
                )
            )
        if identity is None:
            raise ValueError("operator identity has not been provisioned")
        # A lost lease or expired login transaction cannot create a session.
        if not _finish_state(redis, state, lock_token):
            raise HTTPException(
                status_code=400,
                detail="Authentication state is invalid or expired. Start a new login.",
            )
        refresh_token = tokens["refresh_token"]
        csrf = secrets.token_urlsafe(32)
        opaque = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(seconds=settings.operator_session_absolute_ttl_seconds)
        with SessionLocal.begin() as db:
            db.add(
                OperatorSession(
                    session_id=uuid4(),
                    cookie_hash=_digest(opaque),
                    issuer=claims["iss"],
                    subject=claims["sub"],
                    workos_session_id=claims["sid"],
                    authentication_method=authentication_method,
                    auth_policy_version=AUTH_POLICY_VERSION,
                    access_token_encrypted=_fernet().encrypt(access_token.encode()).decode(),
                    refresh_token_encrypted=_fernet().encrypt(refresh_token.encode()).decode(),
                    csrf_hash=_digest(csrf),
                    created_at=now,
                    last_seen_at=now,
                    expires_at=expires_at,
                )
            )
        response = RedirectResponse(settings.operator_frontend_url, status_code=303)
        response.delete_cookie(STATE_COOKIE, path="/api/v1/operator/auth/callback", secure=_cookie_secure(), httponly=True, samesite="lax")
        _set_cookies(response, opaque, csrf, settings.operator_session_absolute_ttl_seconds)
        return response
    except HTTPException:
        raise
    except (WorkOSTransientError, PyJWKClientConnectionError, SQLAlchemyError):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Authentication could not be confirmed. Start a new login.",
        ) from None
    except Exception as exc:
        logger.warning("WorkOS callback rejected", extra={"error_type": type(exc).__name__})
        raise HTTPException(status_code=401, detail="Authentication could not be completed") from None


def _session_snapshot(opaque_hash: str, now: datetime, request: Request) -> dict:
    """Read/lock local rows briefly; no provider/JWKS call is allowed in here."""
    invalid = False
    snapshot = None
    with SessionLocal.begin() as db:
        row = db.scalar(
            select(OperatorSession)
            .where(OperatorSession.cookie_hash == opaque_hash)
            .with_for_update()
        )
        if (
            row is None or row.revoked_at is not None or row.expires_at <= now
            or row.last_seen_at < now - timedelta(seconds=settings.operator_session_idle_ttl_seconds)
        ):
            invalid = True
        elif not _session_policy_is_current(row):
            # Legacy and unsupported sessions cannot become eligible by refresh.
            row.revoked_at = now
            db.flush()
            invalid = True
        else:
            if request.headers.get("origin") is not None and request.headers["origin"] not in settings.allowed_origin_list:
                raise HTTPException(status_code=403, detail="Request origin is not authorized")
            if request.method not in {"GET", "HEAD", "OPTIONS"}:
                _require_csrf(request, row.csrf_hash)
            # Serialize with trusted identity provisioning/revocation in a short
            # transaction, then release all DB locks before network operations.
            lock_operator_identity(db, row.issuer, row.subject)
            identity = db.scalar(
                select(OperatorIdentity).where(
                    OperatorIdentity.issuer == row.issuer,
                    OperatorIdentity.subject == row.subject,
                )
            )
            if identity is None or not identity.is_active or identity.revoked_at is not None:
                row.revoked_at = now
                db.flush()
                invalid = True
            else:
                snapshot = {
                    "session_id": row.session_id,
                    "cookie_hash": row.cookie_hash,
                    "issuer": row.issuer,
                    "subject": row.subject,
                    "workos_session_id": row.workos_session_id,
                    "authentication_method": row.authentication_method,
                    "auth_policy_version": row.auth_policy_version,
                    "access_token_encrypted": row.access_token_encrypted,
                    "refresh_token_encrypted": row.refresh_token_encrypted,
                    "csrf_hash": row.csrf_hash,
                    "created_at": row.created_at,
                    "last_seen_at": row.last_seen_at,
                    "expires_at": row.expires_at,
                    "revoked_at": row.revoked_at,
                }
    if invalid:
        raise HTTPException(status_code=401, detail="Operator session is invalid or expired")
    assert snapshot is not None
    return snapshot


def _revoke_local_session(snapshot: dict, now: datetime) -> None:
    try:
        with SessionLocal.begin() as db:
            row = db.scalar(
                select(OperatorSession).where(OperatorSession.session_id == snapshot["session_id"]).with_for_update()
            )
            if (row is not None and row.revoked_at is None
                    and row.access_token_encrypted == snapshot["access_token_encrypted"]
                    and row.refresh_token_encrypted == snapshot["refresh_token_encrypted"]):
                row.revoked_at = now
                db.flush()
    except SQLAlchemyError:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is temporarily unavailable",
        ) from None

def _persist_rotated_tokens_after_jwks_failure(
    snapshot: dict,
    now: datetime,
    rotated: tuple[str, str],
):
    invalid = False
    changed = False

    with SessionLocal.begin() as db:
        row = db.scalar(
            select(OperatorSession).where(
                OperatorSession.session_id == snapshot["session_id"]
            ).with_for_update()
        )

        if (
            row is None
            or row.revoked_at is not None
            or row.expires_at <= now
            or row.last_seen_at
            < now - timedelta(seconds=settings.operator_session_idle_ttl_seconds)
        ):
            invalid = True
        elif (
            not _session_policy_is_current(row)
            or row.authentication_method != snapshot["authentication_method"]
            or row.auth_policy_version != snapshot["auth_policy_version"]
        ):
            row.revoked_at = now
            db.flush()
            invalid = True
        else:
            lock_operator_identity(db, row.issuer, row.subject)
            identity = db.scalar(
                select(OperatorIdentity).where(
                    OperatorIdentity.issuer == row.issuer,
                    OperatorIdentity.subject == row.subject,
                )
            )

            if identity is None or not identity.is_active or identity.revoked_at is not None:
                row.revoked_at = now
                db.flush()
                invalid = True
            elif (
                row.access_token_encrypted != snapshot["access_token_encrypted"]
                or row.refresh_token_encrypted != snapshot["refresh_token_encrypted"]
            ):
                changed = True
            else:
                row.access_token_encrypted = rotated[0]
                row.refresh_token_encrypted = rotated[1]
                db.flush()

    if changed:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is temporarily unavailable",
        )

    if invalid:
        raise HTTPException(
            status_code=401,
            detail="Operator session is invalid or expired",
        )

def _finalize_session(snapshot: dict, claims: dict, now: datetime, rotated: tuple[str, str] | None):
    invalid = False
    changed = False
    returned = None
    with SessionLocal.begin() as db:
        row = db.scalar(
            select(OperatorSession).where(
                OperatorSession.session_id == snapshot["session_id"]
            ).with_for_update()
        )
        if (
            row is None or row.revoked_at is not None or row.expires_at <= now
            or row.last_seen_at < now - timedelta(seconds=settings.operator_session_idle_ttl_seconds)
        ):
            invalid = True
        elif (
            not _session_policy_is_current(row)
            or row.authentication_method != snapshot["authentication_method"]
            or row.auth_policy_version != snapshot["auth_policy_version"]
        ):
            row.revoked_at = now
            db.flush()
            invalid = True
        else:
            lock_operator_identity(db, row.issuer, row.subject)
            identity = db.scalar(
                select(OperatorIdentity).where(
                    OperatorIdentity.issuer == row.issuer,
                    OperatorIdentity.subject == row.subject,
                )
            )
            if identity is None or not identity.is_active or identity.revoked_at is not None:
                row.revoked_at = now
                db.flush()
                invalid = True
            elif (
                row.access_token_encrypted != snapshot["access_token_encrypted"]
                or row.refresh_token_encrypted != snapshot["refresh_token_encrypted"]
            ):
                # An unexpected concurrent writer changed provider credentials.
                # Do not overwrite its state with a response based on old tokens.
                changed = True
            elif (
                claims.get("iss") != row.issuer or claims.get("sub") != row.subject
                or claims.get("sid") != row.workos_session_id
            ):
                row.revoked_at = now
                db.flush()
                invalid = True
            else:
                if rotated is not None:
                    row.access_token_encrypted = rotated[0]
                    row.refresh_token_encrypted = rotated[1]
                row.last_seen_at = now
                db.flush()
                returned = {
                    "session_id": row.session_id, "cookie_hash": row.cookie_hash,
                    "issuer": row.issuer, "subject": row.subject,
                    "workos_session_id": row.workos_session_id,
                    "authentication_method": row.authentication_method,
                    "auth_policy_version": row.auth_policy_version,
                    "access_token_encrypted": row.access_token_encrypted,
                    "refresh_token_encrypted": row.refresh_token_encrypted,
                    "csrf_hash": row.csrf_hash, "created_at": row.created_at,
                    "last_seen_at": row.last_seen_at, "expires_at": row.expires_at,
                    "revoked_at": row.revoked_at,
                }
    if changed:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is temporarily unavailable",
        )
    if invalid:
        raise HTTPException(status_code=401, detail="Operator session is invalid or expired")
    if returned is None:
        raise HTTPException(status_code=401, detail="Operator session is invalid or expired")
    return SimpleNamespace(**returned)


def _stored_access_claims(snapshot: dict) -> dict | None:
    """Only an expired access token can initiate refresh."""
    try:
        access = _fernet().decrypt(snapshot["access_token_encrypted"].encode()).decode()
        return _validate_access_token(access)
    except _VerifiedExpiry as expired:
        if expired.binding == (snapshot["issuer"], snapshot["subject"], snapshot["workos_session_id"]):
            return None
        _revoke_local_session(snapshot, datetime.now(timezone.utc))
        raise HTTPException(status_code=401, detail="Operator session is invalid or expired") from None
    except PyJWKClientConnectionError:
        raise HTTPException(status_code=503, detail="Operator authentication is temporarily unavailable") from None
    except Exception:
        _revoke_local_session(snapshot, datetime.now(timezone.utc))
        raise HTTPException(status_code=401, detail="Operator session is invalid or expired") from None


def _load_session(request: Request, *, refresh: bool = True) -> tuple[OperatorSession, dict]:
    _enabled()
    opaque = request.cookies.get(SESSION_COOKIE)
    if not opaque or len(opaque) > 128:
        raise HTTPException(status_code=401, detail="Operator session is required")
    now = datetime.now(timezone.utc)
    try:
        snapshot = _session_snapshot(_digest(opaque), now, request)
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Operator authentication is temporarily unavailable") from None

    claims = _stored_access_claims(snapshot)
    rotated = None
    if claims is None:
        if not refresh:
            raise HTTPException(status_code=401, detail="Operator session is expired")
        redis = getattr(getattr(request, "app", None), "state", None)
        redis = getattr(redis, "redis_client", None)
        if redis is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Operator authentication is temporarily unavailable",
            )
        lock_key = f"sentinelx:auth:session-refresh:{snapshot['session_id']}"
        lock_token = secrets.token_urlsafe(32)
        try:
            acquired = redis.set(lock_key, lock_token, nx=True, ex=SESSION_REFRESH_LOCK_TTL)
        except Exception:
            raise HTTPException(status_code=503, detail="Operator authentication is temporarily unavailable") from None
        if not acquired:
            raise HTTPException(status_code=503, detail="Operator authentication is temporarily unavailable")
        try:
            try:
                snapshot = _session_snapshot(_digest(opaque), datetime.now(timezone.utc), request)
            except SQLAlchemyError:
                raise HTTPException(status_code=503, detail="Operator authentication is temporarily unavailable") from None
            claims = _stored_access_claims(snapshot)
            if claims is None:
                try:
                    refresh_token = _fernet().decrypt(snapshot["refresh_token_encrypted"].encode()).decode()
                    fields = {
                        "grant_type": "refresh_token", "client_id": settings.workos_client_id,
                        "refresh_token": refresh_token,
                    }
                    tokens = _workos_post("authenticate", fields)
                    claims = _validate_access_token(tokens["access_token"])
                    if (
                        claims.get("iss") != snapshot["issuer"]
                        or claims.get("sub") != snapshot["subject"]
                        or claims.get("sid") != snapshot["workos_session_id"]
                    ):
                        _revoke_local_session(snapshot, datetime.now(timezone.utc))
                        raise HTTPException(status_code=401, detail="Operator session is invalid or expired")
                    rotated = (
                        _fernet().encrypt(tokens["access_token"].encode()).decode(),
                        _fernet().encrypt(tokens["refresh_token"].encode()).decode(),
                    )
                except WorkOSTransientError:
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Operator authentication is temporarily unavailable",
                    ) from None
                except PyJWKClientConnectionError:
                    if "tokens" in locals() and "refresh_token" in tokens:
                        rotated = (
                            _fernet().encrypt(tokens["access_token"].encode()).decode(),
                            _fernet().encrypt(tokens["refresh_token"].encode()).decode(),
                        )
                        try:
                            _persist_rotated_tokens_after_jwks_failure(
                                snapshot,
                                datetime.now(timezone.utc),
                                rotated,
                            )
                        except SQLAlchemyError:
                            raise HTTPException(
                                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                                detail="Operator authentication is temporarily unavailable",
                            ) from None
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Operator authentication is temporarily unavailable",
                    ) from None
                except HTTPException:
                    raise
                except Exception:
                    _revoke_local_session(snapshot, datetime.now(timezone.utc))
                    raise HTTPException(status_code=401, detail="Operator session is invalid or expired") from None

            try:
                returned = _finalize_session(snapshot, claims, datetime.now(timezone.utc), rotated)
            except SQLAlchemyError:
                raise HTTPException(status_code=503, detail="Operator authentication is temporarily unavailable") from None
        finally:
            try:
                redis.eval(RELEASE_REDIS_LOCK_SCRIPT, 1, lock_key, lock_token)
            except Exception:
                logger.warning("Could not release operator refresh lease; it will expire", extra={"error_type": "redis_release"})
        return returned, claims

    try:
        returned = _finalize_session(snapshot, claims, datetime.now(timezone.utc), rotated)
    except SQLAlchemyError:
        raise HTTPException(status_code=503, detail="Operator authentication is temporarily unavailable") from None
    return returned, claims


@router.get("/session")
def session(request: Request):
    row, claims = _load_session(request)
    csrf = request.cookies.get(CSRF_COOKIE)
    return {"authenticated": True, "subject": row.subject, "issuer": row.issuer,
            "csrf_token": csrf, "expires_at": row.expires_at.isoformat(), "operator_id": claims["sub"]}


@router.post("/logout", status_code=204)
def logout(request: Request, response: Response):
    _enabled()
    opaque = request.cookies.get(SESSION_COOKIE)
    if opaque:
        # Local revocation must remain available during a provider/JWKS outage.
        with SessionLocal.begin() as db:
            row = db.scalar(select(OperatorSession).where(OperatorSession.cookie_hash == _digest(opaque)).with_for_update())
            if row is not None and row.revoked_at is None:
                _require_csrf(request, row.csrf_hash)
                queue_logout(row, datetime.now(timezone.utc))
                local_id = row.session_id
            else:
                local_id = None
        if local_id is not None:
            try:
                deliver_one(SessionLocal, local_id=local_id)
            except Exception:
                logger.error("Operator revocation delivery interrupted; polling will resume")
    _clear_cookies(response)
    response.status_code = status.HTTP_204_NO_CONTENT
    return response


def _require_csrf(request: Request, csrf_hash: str) -> None:
    if request.headers.get("origin") not in settings.allowed_origin_list:
        raise HTTPException(status_code=403, detail="Request origin is not authorized")
    csrf = request.headers.get("x-csrf-token", "")
    cookie = request.cookies.get(CSRF_COOKIE, "")
    if (not csrf or not csrf.isascii() or not cookie.isascii()
            or not hmac.compare_digest(csrf, cookie)
            or not hmac.compare_digest(_digest(csrf), csrf_hash)):
        raise HTTPException(status_code=403, detail="CSRF validation failed")


def authenticate_browser_request(request: Request) -> tuple[str, str]:
    row, _claims = _load_session(request)
    return row.issuer, row.subject


def get_browser_principal(request: Request):
    from src.operators.identity import OperatorPrincipal
    issuer, subject = authenticate_browser_request(request)
    return OperatorPrincipal(issuer=issuer, subject=subject)
