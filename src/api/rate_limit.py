"""Small atomic Redis fixed-window limiter for public producer ingestion."""

from __future__ import annotations

import hashlib

from redis.exceptions import RedisError


_INCREMENT_WINDOW = """
local count = redis.call('INCR', KEYS[1])
if count == 1 then redis.call('EXPIRE', KEYS[1], ARGV[1]) end
return {count, redis.call('TTL', KEYS[1])}
"""


class RateLimitUnavailable(RuntimeError):
    """The abuse-control dependency is unavailable; callers must fail closed."""


class RateLimitExceeded(RuntimeError):
    def __init__(self, retry_after: int):
        self.retry_after = max(1, retry_after)
        super().__init__("rate limit exceeded")


def _key_part(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()


def consume_limit(redis_client, *, namespace: str, identity: str, limit: int, window: int = 60) -> None:
    try:
        count, ttl = redis_client.eval(
            _INCREMENT_WINDOW,
            1,
            f"sentinelx:ratelimit:{namespace}:{_key_part(identity)}",
            window,
        )
    except (RedisError, OSError, TimeoutError) as exc:
        raise RateLimitUnavailable from exc
    if int(count) > limit:
        raise RateLimitExceeded(int(ttl))
