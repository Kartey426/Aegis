"""
URLhaus domain/URL reputation lookup.

At scan time: queries the local threat_intel table (populated by the daily
ThreatFeedConnector pull) — no external API call at scan time.

For direct lookups (enrichment agent): hits the URLhaus API.

Response shape (confirmed):
  query_status: "is_host" | "no_results"   (host lookup)
  query_status: "is_url"  | "no_results"   (url lookup)
  urls[].url_status   → "online" | "offline"
  urls[].threat       → "malware_download"
  urls[].tags         → ["Emotet", ...]
"""

from __future__ import annotations

from dataclasses import dataclass, field

import httpx

from aegis.config.settings import settings

_HOST_URL = "https://urlhaus-api.abuse.ch/v1/host/"
_URL_LOOKUP = "https://urlhaus-api.abuse.ch/v1/url/"
_HEADERS = lambda: {"Auth-Key": settings.abusech_api_key}  # noqa: E731


@dataclass
class URLhausResult:
    value: str
    found: bool
    threat: str | None = None
    url_status: str | None = None    # "online" | "offline"
    tags: list[str] = field(default_factory=list)


async def lookup_domain(domain: str) -> URLhausResult:
    """
    Query URLhaus for the given domain/host.
    Returns URLhausResult(found=False) when query_status is 'no_results'.
    """
    async with httpx.AsyncClient(verify=False) as client:
        resp = await client.post(
            _HOST_URL,
            data={"host": domain},
            headers=_HEADERS(),
            timeout=10,
        )
    resp.raise_for_status()
    body = resp.json()

    if body.get("query_status") != "is_host":
        return URLhausResult(value=domain, found=False)

    urls = body.get("urls") or []
    # Collect unique threats and tags across all associated URLs
    threats = {u["threat"] for u in urls if u.get("threat")}
    tags: list[str] = []
    for u in urls:
        tags.extend(u.get("tags") or [])
    statuses = {u.get("url_status") for u in urls}
    online = "online" if "online" in statuses else "offline"

    return URLhausResult(
        value=domain,
        found=True,
        threat=next(iter(threats), None),
        url_status=online,
        tags=list(set(tags)),
    )


async def lookup_url(url: str) -> URLhausResult:
    """
    Query URLhaus for the given URL.
    Returns URLhausResult(found=False) when query_status is 'no_results'.
    """
    async with httpx.AsyncClient(verify=False) as client:
        resp = await client.post(
            _URL_LOOKUP,
            data={"url": url},
            headers=_HEADERS(),
            timeout=10,
        )
    resp.raise_for_status()
    body = resp.json()

    if body.get("query_status") != "is_url":
        return URLhausResult(value=url, found=False)

    return URLhausResult(
        value=url,
        found=True,
        threat=body.get("threat"),
        url_status=body.get("url_status"),
        tags=body.get("tags") or [],
    )
