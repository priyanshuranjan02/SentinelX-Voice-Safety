"""Shared delivery boundaries. PostgreSQL evidence survives Redis stream replacement."""

import hashlib
import json
import math
import re

from sqlalchemy import select

from src.db.models import ConsumerDeadLetter
from src.schemas.events import CanonicalVoiceEvent


EXHAUSTED = "processing_attempts_exhausted"


def retry_backoff(base: float, maximum: float, failures: int) -> float:
    # A positive finite float reaches any finite ceiling in at most 2098 doublings.
    exponent = min(max(failures - 1, 0), 2098)
    try:
        return min(math.ldexp(base, exponent), maximum)
    except OverflowError:
        return maximum


def stream_id(value: str | bytes) -> str:
    if not isinstance(value, (str, bytes)) or len(value) > 41:
        raise ValueError("invalid stream ID")
    if isinstance(value, bytes):
        value = value.decode("ascii")
    if not re.fullmatch(r"(?:0|[1-9][0-9]{0,19})-(?:0|[1-9][0-9]{0,19})", value):
        raise ValueError("invalid stream ID")
    if any(int(part) >= 2**64 for part in value.split("-")):
        raise ValueError("invalid stream ID")
    return value


def canonical_digest(event: CanonicalVoiceEvent) -> str:
    return hashlib.sha256(event.model_dump_json().encode()).hexdigest()


def terminal_letters(db, event_ids):
    grouped = {}
    if event_ids:
        for letter in db.scalars(select(ConsumerDeadLetter).where(
            ConsumerDeadLetter.event_id.in_(event_ids),
            ConsumerDeadLetter.error_class == EXHAUSTED,
        )).all():
            grouped.setdefault(letter.event_id, []).append(letter)
    return grouped


def terminal_match(letters, event_id: str, payload: dict):
    """A corrupted copy with the right ID has no authority over another payload."""
    if not letters:
        return None
    event = CanonicalVoiceEvent.model_validate(payload)
    if event.event_id != event_id:
        return None
    digest = canonical_digest(event)
    # Historical dead letters predate normalized digests. Only recognize exact
    # bytes of known serializations, never infer terminal status from ID alone.
    wire = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    legacy = {hashlib.sha256(wire).hexdigest(), digest}
    for letter in letters:
        if letter.event_id != event_id or letter.error_class != EXHAUSTED:
            continue
        metadata = letter.event_metadata
        if not isinstance(metadata, dict):
            continue
        if "canonical_sha256" in metadata:
            if metadata["canonical_sha256"] == digest:
                return letter
        elif letter.payload_sha256 in legacy:
            return letter
    return None
