"""
WHOIS / RDAP domain registration age lookup.

Uses `whoisit` (pure-RDAP, no API key) as the primary source.
Falls back to `python-whois` for TLDs not yet on RDAP.

Results should be cached in Redis with a 7-day TTL (registration date is
stable). A domain age < 30 days is a strong signal; the metadata scorer
weights it when the domain appears in PE extracted strings.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import datetime, timezone

import whoisit

log = logging.getLogger(__name__)


@dataclass
class WhoisResult:
    domain: str
    creation_date: datetime | None
    age_days: int | None
    registrar: str | None = None


async def lookup_domain_age(domain: str) -> WhoisResult:
    """
    Return the domain's registration age in days.
    Tries RDAP (whoisit) first, falls back to python-whois.
    Returns WhoisResult(creation_date=None, age_days=None) on total failure.
    """
    result = await _lookup_rdap(domain)
    if result.creation_date is not None:
        return result
    return await _lookup_whois_fallback(domain)


# ------------------------------------------------------------------
# RDAP via whoisit (primary)
# ------------------------------------------------------------------

async def _lookup_rdap(domain: str) -> WhoisResult:
    try:
        # whoisit.domain is synchronous — run off the event loop
        data = await asyncio.get_event_loop().run_in_executor(
            None, _sync_rdap, domain
        )
        return data
    except Exception as exc:
        log.debug("rdap.lookup_failed", domain=domain, error=str(exc))
        return WhoisResult(domain=domain, creation_date=None, age_days=None)


def _sync_rdap(domain: str) -> WhoisResult:
    try:
        result = whoisit.domain(domain)
    except Exception:
        # Some TLDs require follow_related=False
        result = whoisit.domain(domain, follow_related=False)

    creation = result.get("registration_date") or result.get("created")
    if isinstance(creation, datetime) and creation.tzinfo is None:
        creation = creation.replace(tzinfo=timezone.utc)

    registrar = None
    for entity in result.get("entities", []):
        if "registrar" in entity.get("roles", []):
            registrar = entity.get("name")
            break

    return WhoisResult(
        domain=domain,
        creation_date=creation if isinstance(creation, datetime) else None,
        age_days=_age(creation if isinstance(creation, datetime) else None),
        registrar=registrar,
    )


# ------------------------------------------------------------------
# python-whois fallback
# ------------------------------------------------------------------

async def _lookup_whois_fallback(domain: str) -> WhoisResult:
    try:
        return await asyncio.get_event_loop().run_in_executor(
            None, _sync_whois, domain
        )
    except Exception as exc:
        log.debug("whois.fallback_failed", domain=domain, error=str(exc))
        return WhoisResult(domain=domain, creation_date=None, age_days=None)


def _sync_whois(domain: str) -> WhoisResult:
    import whois  # python-whois

    w = whois.whois(domain)
    creation = w.creation_date
    if isinstance(creation, list):
        creation = creation[0]
    if isinstance(creation, datetime) and creation.tzinfo is None:
        creation = creation.replace(tzinfo=timezone.utc)

    return WhoisResult(
        domain=domain,
        creation_date=creation if isinstance(creation, datetime) else None,
        age_days=_age(creation if isinstance(creation, datetime) else None),
        registrar=w.registrar,
    )


# ------------------------------------------------------------------
# Helper
# ------------------------------------------------------------------

def _age(creation_date: datetime | None) -> int | None:
    if creation_date is None:
        return None
    now = datetime.now(tz=timezone.utc)
    if creation_date.tzinfo is None:
        creation_date = creation_date.replace(tzinfo=timezone.utc)
    return max(0, (now - creation_date).days)

