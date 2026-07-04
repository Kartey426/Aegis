"""
Redis cache client, key schema constants, and TTL helpers.

Key schema:
  hash:{sha256}      → verdict JSON,       TTL = HASH_VERDICT_TTL   (7d)
  domain:{domain}    → reputation JSON,    TTL = DOMAIN_REP_TTL     (24h)
  whois:{domain}     → WHOIS JSON,         TTL = WHOIS_TTL          (7d)
"""

from __future__ import annotations

import json
from typing import Any
from redis.asyncio import Redis
from aegis.config.settings import settings

HASH_VERDICT_TTL = settings.hash_verdict_ttl
DOMAIN_REP_TTL = settings.domain_reputation_ttl
WHOIS_TTL = settings.whois_ttl


def get_redis_client() -> Redis:
    """Return a configured async Redis client. Call once at startup."""
    return Redis.from_url(settings.redis_url, decode_responses=True)


async def cache_get(client: Redis, key: str) -> dict[str, Any] | None:
    """Retrieve and JSON-deserialize a cached value. Returns None on miss."""
    val = await client.get(key)
    if val is not None:
        return json.loads(val)
    return None


async def cache_set(client: Redis, key: str, value: dict[str, Any], ttl: int) -> None:
    """JSON-serialize and store a value with the given TTL (seconds)."""
    await client.set(key, json.dumps(value), ex=ttl)
