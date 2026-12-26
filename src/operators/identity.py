"""Provider-neutral boundary for a trusted operator token verifier.

This module does not validate tokens itself. A deployment must explicitly install
an approved verifier on ``app.state.operator_token_verifier`` before using this
dependency. With no verifier configured, authenticated routes fail closed.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from fastapi import Header, HTTPException, Request, status
from starlette.concurrency import run_in_threadpool

from src.core.config import settings


class OperatorAuthenticationError(Exception):
    """Raised by an installed verifier when a presented token is invalid."""


@dataclass(frozen=True, slots=True)
class OperatorPrincipal:
    """Stable identity returned only after a verifier validates the assertion."""

    issuer: str
    subject: str

    def __post_init__(self) -> None:
        if not self.issuer.strip() or not self.subject.strip():
            raise ValueError("operator issuer and subject must not be blank")


class OperatorTokenVerifier(Protocol):
    """Adapter contract for an approved provider or trusted authentication layer."""

    async def verify_token(self, token: str) -> OperatorPrincipal:
        """Validate signature, issuer, audience, expiry, and subject before returning."""


async def get_operator_principal(
    request: Request,
    authorization: str | None = Header(default=None),
) -> OperatorPrincipal:
    """Authenticate a bearer token through the explicitly configured verifier."""
    if not settings.operator_auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is disabled",
        )
    if authorization is None and request.cookies.get("sentinelx_session"):
        from src.operators.workos_auth import get_browser_principal

        return await run_in_threadpool(get_browser_principal, request)
    if not isinstance(authorization, str):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Operator authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )

    scheme, separator, token = authorization.partition(" ")
    if (
        not separator
        or scheme.lower() != "bearer"
        or not token
        or token != token.strip()
        or any(character.isspace() for character in token)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid operator credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    verifier: OperatorTokenVerifier | None = getattr(
        request.app.state, "operator_token_verifier", None
    )
    if verifier is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is not configured",
        )

    try:
        principal = await verifier.verify_token(token)
    except OperatorAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid operator credentials",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except Exception as exc:
        # Provider outages and verifier bugs must fail closed without exposing
        # implementation details or treating an incomplete verification as valid.
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is temporarily unavailable",
        ) from exc

    if not isinstance(principal, OperatorPrincipal):
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Operator authentication is not configured",
        )
    return principal
