"""Secure generation, verification, and operator provisioning for producer credentials."""

import argparse
import hashlib
import hmac
import re
import secrets
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from src.core.config import settings
from src.db.models import ProducerCredential

_DUMMY_DIGEST = "0" * 64


class ProducerAuthenticationError(Exception):
    """Invalid, expired, or revoked producer credential; intentionally generic."""


class ProducerAuthorizationError(Exception):
    """Authenticated producer attempted an unauthorized tenant/agent operation."""


class CredentialConfigurationError(Exception):
    """Credential pepper is missing or malformed."""


@dataclass(frozen=True)
class ProducerPrincipal:
    credential_id: str
    tenant_id: str
    agent_id: str


@dataclass(frozen=True)
class IssuedCredential:
    credential_id: str
    token: str = field(repr=False)
    tenant_id: str
    agent_id: str
    name: str
    expires_at: datetime | None


def pepper_bytes(configured_value: str | None = None) -> bytes:
    value = configured_value
    if value is None and settings.producer_credential_pepper is not None:
        value = settings.producer_credential_pepper.get_secret_value()
    if not value:
        raise CredentialConfigurationError("producer credential authentication is not configured")
    try:
        decoded = bytes.fromhex(value)
    except ValueError as exc:
        raise CredentialConfigurationError("producer credential authentication is not configured") from exc
    if len(decoded) != 32:
        raise CredentialConfigurationError("producer credential authentication is not configured")
    return decoded


def _digest(pepper: bytes, credential_id: str, secret: str) -> str:
    return hmac.new(
        pepper,
        f"{credential_id}.{secret}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _create_record(
    db: Session,
    *,
    tenant_id: str,
    agent_id: str,
    name: str,
    expires_at: datetime | None,
    pepper: bytes,
) -> IssuedCredential:
    tenant_id, agent_id, name = tenant_id.strip(), agent_id.strip(), name.strip()
    if not tenant_id or not agent_id or not name:
        raise ValueError("tenant_id, agent_id, and name must not be blank")
    if len(tenant_id) > 128 or len(agent_id) > 128 or len(name) > 128:
        raise ValueError("credential identifiers or name exceed supported length")
    if expires_at is not None:
        if expires_at.tzinfo is None or expires_at.utcoffset() is None:
            raise ValueError("expires_at must include a timezone")
        expires_at = expires_at.astimezone(timezone.utc)
        if expires_at <= datetime.now(timezone.utc):
            raise ValueError("expires_at must be in the future")

    credential_id = f"pc_{secrets.token_hex(16)}"
    raw_secret = secrets.token_urlsafe(32)
    db.add(
        ProducerCredential(
            credential_id=credential_id,
            tenant_id=tenant_id,
            agent_id=agent_id,
            name=name,
            secret_hash=_digest(pepper, credential_id, raw_secret),
            expires_at=expires_at,
        )
    )
    return IssuedCredential(
        credential_id=credential_id,
        token=f"{credential_id}.{raw_secret}",
        tenant_id=tenant_id,
        agent_id=agent_id,
        name=name,
        expires_at=expires_at,
    )


def issue_producer_credential(
    db: Session,
    *,
    tenant_id: str,
    agent_id: str,
    name: str,
    expires_at: datetime | None = None,
    pepper: bytes | None = None,
) -> IssuedCredential:
    resolved_pepper = pepper or pepper_bytes()
    with db.begin():
        issued = _create_record(
            db, tenant_id=tenant_id, agent_id=agent_id, name=name,
            expires_at=expires_at, pepper=resolved_pepper,
        )
    return issued


def rotate_producer_credential(
    db: Session,
    old_credential_id: str,
    *,
    tenant_id: str,
    agent_id: str,
    name: str,
    expires_at: datetime | None = None,
    pepper: bytes | None = None,
) -> IssuedCredential:
    resolved_pepper = pepper or pepper_bytes()
    with db.begin():
        old = db.scalar(
            select(ProducerCredential)
            .where(ProducerCredential.credential_id == old_credential_id)
            .with_for_update()
        )
        if old is None or old.revoked_at is not None:
            raise ValueError("old credential does not exist or is already revoked")
        if old.tenant_id != tenant_id.strip() or old.agent_id != agent_id.strip():
            raise ValueError("rotation must preserve the credential tenant and agent")
        issued = _create_record(
            db, tenant_id=tenant_id, agent_id=agent_id, name=name,
            expires_at=expires_at, pepper=resolved_pepper,
        )
        old.revoked_at = datetime.now(timezone.utc)
    return issued


def revoke_producer_credential(db: Session, credential_id: str) -> bool:
    with db.begin():
        credential = db.scalar(
            select(ProducerCredential)
            .where(ProducerCredential.credential_id == credential_id)
            .with_for_update()
        )
        if credential is None:
            return False
        if credential.revoked_at is None:
            credential.revoked_at = datetime.now(timezone.utc)
    return True


def authenticate_producer(
    db: Session,
    authorization: str | None,
    *,
    pepper: bytes | None = None,
) -> ProducerPrincipal:
    resolved_pepper = pepper or pepper_bytes()
    credential_id = "pc_" + ("0" * 32)
    secret = ""
    if (
        isinstance(authorization, str)
        and len(authorization) <= 128
        and authorization[:7].lower() == "bearer "
    ):
        token = authorization[7:]
        token_id, separator, token_secret = token.partition(".")
        if (
            separator
            and re.fullmatch(r"pc_[0-9a-f]{32}", token_id)
            and re.fullmatch(r"[A-Za-z0-9_-]{43}", token_secret)
        ):
            credential_id, secret = token_id, token_secret

    candidate = _digest(resolved_pepper, credential_id, secret)
    credential = db.scalar(
        select(ProducerCredential)
        .where(ProducerCredential.credential_id == credential_id)
        .with_for_update(read=True)
    )
    expected = credential.secret_hash if credential is not None else _DUMMY_DIGEST
    digest_matches = hmac.compare_digest(candidate, expected)
    now = datetime.now(timezone.utc)
    if (
        credential is None
        or not digest_matches
        or credential.revoked_at is not None
        or (credential.expires_at is not None and credential.expires_at <= now)
    ):
        raise ProducerAuthenticationError
    return ProducerPrincipal(
        credential_id=credential.credential_id,
        tenant_id=credential.tenant_id,
        agent_id=credential.agent_id,
    )


def _parse_expiration(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        result = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("expiration must be ISO-8601") from exc
    if result.tzinfo is None or result.utcoffset() is None:
        raise argparse.ArgumentTypeError("expiration must include a timezone")
    return result.astimezone(timezone.utc)


def main() -> None:
    """Operator-only local CLI. The raw token is printed once after commit."""
    parser = argparse.ArgumentParser(description="Provision SentinelX producer credentials")
    sub = parser.add_subparsers(dest="action", required=True)
    for action in ("issue", "rotate"):
        command = sub.add_parser(action)
        command.add_argument("--tenant-id", required=True)
        command.add_argument("--agent-id", required=True)
        command.add_argument("--name", required=True)
        command.add_argument("--expires-at", type=_parse_expiration)
        if action == "rotate":
            command.add_argument("--old-credential-id", required=True)
    revoke = sub.add_parser("revoke")
    revoke.add_argument("--credential-id", required=True)
    args = parser.parse_args()

    from src.db.session import SessionLocal

    try:
        with SessionLocal() as db:
            if args.action == "revoke":
                if not revoke_producer_credential(db, args.credential_id):
                    parser.error("credential ID not found")
                print("Credential revoked.")
                return
            if args.action == "issue":
                issued = issue_producer_credential(
                    db, tenant_id=args.tenant_id, agent_id=args.agent_id,
                    name=args.name, expires_at=args.expires_at,
                )
            else:
                issued = rotate_producer_credential(
                    db, args.old_credential_id, tenant_id=args.tenant_id,
                    agent_id=args.agent_id, name=args.name, expires_at=args.expires_at,
                )
        print(f"Credential ID: {issued.credential_id}")
        print(f"Tenant: {issued.tenant_id}; agent: {issued.agent_id}; name: {issued.name}")
        print("Copy this token now; it will not be shown again:")
        print(issued.token)
    except (CredentialConfigurationError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
