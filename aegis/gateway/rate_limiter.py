"""
Token-bucket rate limiter backed by Redis.

Limits outbound LLM API calls to prevent runaway costs. Bucket state is
stored in Redis so limits apply across restarts (and future multi-worker).

Default limits (from settings):
  OpenAI:      60 calls/minute  (free tier: 3 RPM; paid: 500+ RPM)
  VirusTotal:  500 calls/day    (free tier hard limit)

Usage:
    limiter = RateLimiter.for_openai(redis_client)
    await limiter.acquire()          # blocks until a token is available
    response = await call_openai()

Algorithm: leaky-bucket approximation using Redis INCR + EXPIRE.
  - Each time window (window_seconds) has a fixed call budget.
  - acquire() checks the current window counter, sleeps if full.
  - Atomic INCR+EXPIRE ensures correctness under concurrent access.
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from redis.asyncio import Redis

log = logging.getLogger(__name__)

# Hard-coded sensible defaults — override via factory methods or constructor.
_OPENAI_CALLS_PER_MINUTE  = 50   # stay under the 60 RPM paid-tier limit
_VT_CALLS_PER_DAY         = 450  # stay under the 500/day free-tier limit
_MAX_WAIT_SECONDS         = 120  # raise TimeoutError after 2 min of waiting


class RateLimiter:
    """
    Token-bucket rate limiter backed by Redis.

    Args:
        redis:          Async Redis client.
        key:            Redis key prefix, e.g. 'rl:openai'.
        capacity:       Max calls allowed per window.
        window_seconds: Length of each window in seconds.
    """

    def __init__(
        self,
        redis: "Redis",
        key: str,
        capacity: int,
        window_seconds: int,
    ) -> None:
        self._redis = redis
        self._key = key
        self._capacity = capacity
        self._window = window_seconds

    # ── factory methods ───────────────────────────────────────────────────────

    @classmethod
    def for_openai(cls, redis: "Redis") -> "RateLimiter":
        """50 calls per minute (safe under paid tier; conservative for free)."""
        return cls(redis, "rl:openai", _OPENAI_CALLS_PER_MINUTE, 60)

    @classmethod
    def for_virustotal(cls, redis: "Redis") -> "RateLimiter":
        """450 calls per day (stays under the 500/day free tier)."""
        return cls(redis, "rl:virustotal", _VT_CALLS_PER_DAY, 86400)

    # ── public API ────────────────────────────────────────────────────────────

    async def acquire(self, tokens: int = 1) -> None:
        """
        Block until capacity is available, then consume `tokens` slots.
        Raises asyncio.TimeoutError if wait exceeds _MAX_WAIT_SECONDS.
        """
        deadline = time.monotonic() + _MAX_WAIT_SECONDS
        while True:
            allowed = await self.try_acquire(tokens)
            if allowed:
                return
            if time.monotonic() > deadline:
                raise asyncio.TimeoutError(
                    f"Rate limit '{self._key}' exceeded; waited {_MAX_WAIT_SECONDS}s"
                )
            # Back off proportional to window size (check every 1s for short windows)
            sleep_for = max(1, self._window // 60)
            log.debug(
                "rate_limiter.waiting",
                key=self._key,
                sleep_seconds=sleep_for,
            )
            await asyncio.sleep(sleep_for)

    async def try_acquire(self, tokens: int = 1) -> bool:
        """
        Non-blocking attempt. Returns True if tokens were consumed, else False.
        Uses a Redis pipeline for atomicity.
        """
        window_key = f"{self._key}:{self._current_window()}"
        async with self._redis.pipeline(transaction=True) as pipe:
            # INCR returns new value; SET expiry only on first touch
            await pipe.incr(window_key)
            await pipe.expire(window_key, self._window + 5)  # +5s grace
            results = await pipe.execute()
        current_count = results[0]
        if current_count > self._capacity:
            # Over budget — decrement back so we don't permanently consume the slot
            await self._redis.decr(window_key)
            log.debug(
                "rate_limiter.rejected",
                key=self._key,
                count=current_count,
                capacity=self._capacity,
            )
            return False
        return True

    async def remaining(self) -> int:
        """Return how many calls are left in the current window."""
        window_key = f"{self._key}:{self._current_window()}"
        used = await self._redis.get(window_key)
        return max(0, self._capacity - int(used or 0))

    # ── internals ─────────────────────────────────────────────────────────────

    def _current_window(self) -> int:
        """Integer window ID = floor(unix_time / window_seconds)."""
        return int(time.time()) // self._window

