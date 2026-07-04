"""
VirusTotal hash lookup.

Rate-limited to 500 requests/day on the free tier.
Only called when MalwareBazaar returns no result.
Results are cached in Redis with a 7-day TTL.

Response shape (confirmed):
  data.attributes.last_analysis_stats:
    malicious, suspicious, undetected, harmless, timeout,
    confirmed-timeout, failure, type-unsupported
  data.attributes.reputation   → int (negative = bad, e.g. -12 for Emotet)
  data.attributes.meaningful_name → human-readable name
  data.attributes.tags         → ["pedll", ...]

Total engines = sum of all last_analysis_stats values.
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from aegis.config.settings import settings

_API_URL = "https://www.virustotal.com/api/v3/files/{sha256}"


@dataclass
class VirusTotalResult:
    sha256: str
    found: bool
    malicious_count: int = 0
    total_engines: int = 0
    reputation: int = 0          # negative = bad reputation
    meaningful_name: str | None = None
    tags: list[str] = field(default_factory=list)


async def lookup_hash(sha256: str) -> VirusTotalResult:
    """
    Query VirusTotal for the given SHA-256 hash.
    Returns VirusTotalResult(found=False) on 404 (hash unknown to VT).
    Raises httpx.HTTPStatusError on 429 (rate limit) — caller must back off.
    """
    async with httpx.AsyncClient(verify=False) as client:
        resp = await client.get(
            _API_URL.format(sha256=sha256),
            headers={"x-apikey": settings.virustotal_api_key},
            timeout=10,
        )

    if resp.status_code == 404:
        return VirusTotalResult(sha256=sha256, found=False)

    resp.raise_for_status()  # 429 bubbles up to caller
    attrs = resp.json()["data"]["attributes"]
    stats = attrs.get("last_analysis_stats", {})
    total = sum(stats.values())

    return VirusTotalResult(
        sha256=sha256,
        found=True,
        malicious_count=stats.get("malicious", 0),
        total_engines=total,
        reputation=attrs.get("reputation", 0),
        meaningful_name=attrs.get("meaningful_name"),
        tags=attrs.get("tags") or [],
    )
