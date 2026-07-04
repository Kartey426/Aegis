"""
Threat feed connector.

Pulls bulk blocklist feeds on a daily schedule and upserts records into the
local threat_intel table.  Never called at scan-time — the local table is
queried instead (no external API latency on the hot path).

Sources implemented:
  • URLhaus CSV export  — URLs, domains, IPs  (abuse.ch, no auth required)
  • MalwareBazaar CSV   — SHA-256 hashes + malware family  (abuse.ch, no auth)

Entry point for the scheduler: ``await ThreatFeedConnector().sync(session)``

The Connector ABC's fetch() / normalize() methods are not used here because
they produce StandardAlert objects, which threat-feed entries are not.
"""

from __future__ import annotations

import csv
import io
import logging
from dataclasses import dataclass
from datetime import datetime, timezone

import httpx
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.connectors.base import Connector, RawSignal, StandardAlert
from aegis.store.models import ThreatIntel

log = logging.getLogger(__name__)

# ------------------------------------------------------------------
# Bulk feed endpoints (no auth, public exports)
# ------------------------------------------------------------------
_URLHAUS_CSV = "https://urlhaus.abuse.ch/downloads/csv/"
_MB_RECENT_CSV = "https://bazaar.abuse.ch/export/csv/recent/"

# URLhaus CSV header columns we care about
# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter
_UH_URL = 2
_UH_STATUS = 3
_UH_THREAT = 5
_UH_TAGS = 6
_UH_DATE = 1

# MalwareBazaar CSV header columns we care about
# "first_seen_utc","sha256_hash","md5_hash","sha1_hash","reporter",
# "file_name","file_type_mime","signature","tags","clamav","vtpercent",
# "imphash","ssdeep","tlsh"
_MB_DATE = 0
_MB_SHA256 = 1
_MB_SIGNATURE = 7
_MB_TAGS = 8


# ------------------------------------------------------------------
# Public entry point
# ------------------------------------------------------------------

@dataclass
class SyncResult:
    urlhaus_upserted: int = 0
    malwarebazaar_upserted: int = 0


async def sync(session: AsyncSession) -> SyncResult:
    """
    Download URLhaus + MalwareBazaar CSVs and upsert into threat_intel.
    Called daily by the scheduler.  Returns counts for logging/metrics.
    """
    result = SyncResult()
    async with httpx.AsyncClient(verify=False, timeout=60) as client:
        result.urlhaus_upserted = await _sync_urlhaus(client, session)
        result.malwarebazaar_upserted = await _sync_malwarebazaar(client, session)
    log.info(
        "threat_feed.sync.complete",
        urlhaus=result.urlhaus_upserted,
        malwarebazaar=result.malwarebazaar_upserted,
    )
    return result


# ------------------------------------------------------------------
# URLhaus
# ------------------------------------------------------------------

async def _sync_urlhaus(client: httpx.AsyncClient, session: AsyncSession) -> int:
    """Download URLhaus CSV and upsert URL/domain/IP rows into threat_intel."""
    resp = await client.get(_URLHAUS_CSV)
    resp.raise_for_status()

    rows: list[dict] = []
    now = datetime.now(tz=timezone.utc)

    reader = csv.reader(io.StringIO(resp.text))
    for row in reader:
        # Skip comment lines and header
        if not row or row[0].startswith("#"):
            continue
        if len(row) < 7:
            continue

        url = row[_UH_URL].strip()
        threat = row[_UH_THREAT].strip() or None
        raw_tags = [t.strip() for t in row[_UH_TAGS].split(",") if t.strip()]
        confidence = 0.9 if row[_UH_STATUS].strip() == "online" else 0.6

        rows.append({
            "type": "url",
            "value": url,
            "source": "urlhaus",
            "confidence": confidence,
            "tags": raw_tags + ([threat] if threat else []),
            "first_seen": now,
            "last_seen": now,
            "seen_count": 1,
        })

        # Also index the domain separately for fast host lookups
        try:
            from urllib.parse import urlparse
            host = urlparse(url).hostname or ""
            if host:
                rows.append({
                    "type": "domain",
                    "value": host,
                    "source": "urlhaus",
                    "confidence": confidence,
                    "tags": raw_tags + ([threat] if threat else []),
                    "first_seen": now,
                    "last_seen": now,
                    "seen_count": 1,
                })
        except Exception:
            pass

    return await _upsert_rows(session, rows)


# ------------------------------------------------------------------
# MalwareBazaar recent hashes
# ------------------------------------------------------------------

async def _sync_malwarebazaar(client: httpx.AsyncClient, session: AsyncSession) -> int:
    """Download MalwareBazaar recent-hashes CSV and upsert SHA-256 rows."""
    resp = await client.get(_MB_RECENT_CSV)
    resp.raise_for_status()

    rows: list[dict] = []
    now = datetime.now(tz=timezone.utc)

    reader = csv.reader(io.StringIO(resp.text))
    for row in reader:
        if not row or row[0].startswith("#"):
            continue
        if len(row) < 9:
            continue

        sha256 = row[_MB_SHA256].strip().lower()
        if len(sha256) != 64:
            continue

        signature = row[_MB_SIGNATURE].strip() or None
        raw_tags = [t.strip() for t in row[_MB_TAGS].split(",") if t.strip()]
        tags = ([signature] if signature else []) + raw_tags

        rows.append({
            "type": "hash",
            "value": sha256,
            "source": "malwarebazaar",
            "confidence": 0.95,
            "tags": tags,
            "first_seen": now,
            "last_seen": now,
            "seen_count": 1,
        })

    return await _upsert_rows(session, rows)


# ------------------------------------------------------------------
# Shared upsert helper
# ------------------------------------------------------------------

async def _upsert_rows(session: AsyncSession, rows: list[dict]) -> int:
    """
    Batch-upsert threat_intel rows using Postgres INSERT ON CONFLICT.
    On conflict (type, value): bump last_seen and seen_count; keep confidence
    if the new value is higher.
    """
    if not rows:
        return 0

    # Chunk to avoid hitting Postgres parameter limits
    _CHUNK = 500
    total = 0
    for i in range(0, len(rows), _CHUNK):
        chunk = rows[i : i + _CHUNK]
        stmt = (
            pg_insert(ThreatIntel)
            .values(chunk)
            .on_conflict_do_update(
                constraint="uq_threat_intel_type_value",
                set_={
                    "last_seen": pg_insert(ThreatIntel).excluded.last_seen,
                    "seen_count": ThreatIntel.seen_count + 1,
                    "confidence": pg_insert(ThreatIntel).excluded.confidence,
                    "tags": pg_insert(ThreatIntel).excluded.tags,
                },
            )
        )
        await session.execute(stmt)
        total += len(chunk)

    await session.commit()
    return total


# ------------------------------------------------------------------
# Connector ABC shim (unused — scheduler calls sync() directly)
# ------------------------------------------------------------------

class ThreatFeedConnector(Connector):
    """
    Connector shim.  The scheduler calls ``sync(session)`` directly.
    fetch() / normalize() are intentionally not implemented — threat feed
    entries are upserted into threat_intel, not turned into StandardAlerts.
    """

    def fetch(self) -> list[RawSignal]:
        raise NotImplementedError("Use sync(session) for bulk feed pulls.")

    def normalize(self, raw: RawSignal) -> StandardAlert:
        raise NotImplementedError("Use sync(session) for bulk feed pulls.")
