"""Durable logout delivery, owned by the API. No worker access to sessions."""

import asyncio
import logging
import time

import httpx
from sqlalchemy import select

from src.core.config import settings
from src.db.models import OperatorSession
from src.db.session import SessionLocal

logger = logging.getLogger(__name__)
MAX_ATTEMPTS = 6
LEASE_SECONDS = 60
PREFIX = "revoke:v1:"


def _pending(due: int, attempts: int) -> str:
    return f"{PREFIX}{due:020d}:{attempts}"


def queue_logout(row, now):
    """Atomically invalidate and discard credentials. Only the existing SID is needed."""
    row.revoked_at = now
    row.access_token_encrypted = "revoked"
    row.refresh_token_encrypted = _pending(0, 0)


def _send(session_id):
    client = httpx.Client(timeout=httpx.Timeout(5.0, connect=2.0))
    try:
        client.post(
            "https://api.workos.com/user_management/sessions/revoke",
            headers={"Authorization": f"Bearer {settings.workos_api_key.get_secret_value()}"},
            json={"session_id": session_id},
        ).raise_for_status()
    finally:
        client.close()


def deliver_one(sessions=SessionLocal, *, local_id=None) -> bool:
    """Claim with SKIP LOCKED and fence completion with the exact persisted lease."""
    now = int(time.time())
    marker = OperatorSession.refresh_token_encrypted
    query = select(OperatorSession).where(
        OperatorSession.revoked_at.is_not(None),
        marker.startswith(PREFIX),
        marker.collate("C") < _pending(now + 1, 0),
    )
    if local_id is not None:
        query = query.where(OperatorSession.session_id == local_id)
    with sessions.begin() as db:
        row = db.scalar(query.order_by(marker).limit(1).with_for_update(skip_locked=True))
        if row is None:
            return False
        try:
            due, count = map(int, row.refresh_token_encrypted.removeprefix(PREFIX).split(":"))
            if not 0 <= due <= now or not 0 <= count < MAX_ATTEMPTS:
                raise ValueError
        except ValueError:
            row.refresh_token_encrypted = "revocation-failed"
            logger.error("Operator revocation requires manual review")
            return True
        attempt = count + 1
        lease = _pending(now + LEASE_SECONDS, attempt)
        row.refresh_token_encrypted = lease
        local_id, provider_id = row.session_id, row.workos_session_id

    try:
        _send(provider_id)
        result = "revocation-complete"
    except Exception:
        if attempt >= MAX_ATTEMPTS:
            result = "revocation-failed"
            logger.error("Operator revocation exhausted retries; manual review required")
        else:
            result = _pending(int(time.time()) + min(30 * 2 ** count, 600), attempt)
            logger.warning("Operator revocation scheduled for retry attempt=%d", attempt)

    with sessions.begin() as db:
        row = db.scalar(select(OperatorSession).where(
            OperatorSession.session_id == local_id, OperatorSession.revoked_at.is_not(None),
        ).with_for_update())
        if row is not None and row.refresh_token_encrypted == lease:
            row.refresh_token_encrypted = result
    return True


async def retry_loop(stop: asyncio.Event):
    while not stop.is_set():
        try:
            if await asyncio.to_thread(deliver_one):
                continue
        except Exception:
            logger.error("Operator revocation polling failed")
        try:
            await asyncio.wait_for(stop.wait(), timeout=15)
        except asyncio.TimeoutError:
            pass
