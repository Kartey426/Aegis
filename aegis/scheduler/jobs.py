"""
APScheduler job definitions.

Two recurring jobs:
  1. feed_pull_job     — daily pull of URLhaus / MalwareBazaar bulk feeds
  2. incremental_scan  — periodic directory scan via FileScanConnector;
                         each changed file goes through pipeline/processor.py

Both jobs are async, running in the same event loop as FastAPI.
max_instances=1 on each job prevents pile-up if a run takes longer than
the trigger interval.
"""

from __future__ import annotations

import logging

import yaml
from apscheduler.schedulers.asyncio import AsyncIOScheduler

from aegis.config.settings import settings
from aegis.store.postgres import engine
from aegis.store.redis import get_redis_client

log = logging.getLogger(__name__)

# Path to the directories config — resolved relative to the package root
_DIRS_YAML = (
    __import__("pathlib").Path(__file__).parent.parent / "config" / "directories.yaml"
)


# ---------------------------------------------------------------------------
# Scheduler factory
# ---------------------------------------------------------------------------

def build_scheduler() -> AsyncIOScheduler:
    """
    Create and return a configured AsyncIOScheduler with both jobs registered.
    Call scheduler.start() at application startup (done in api/main.py lifespan).
    """
    scheduler = AsyncIOScheduler()

    # Incremental scan — every N minutes
    scheduler.add_job(
        incremental_scan_job,
        trigger="interval",
        minutes=settings.incremental_scan_interval_minutes,
        id="incremental_scan",
        max_instances=1,
        coalesce=True,
        name="Incremental file scan",
    )

    # Daily threat feed pull — cron expression from settings (default 02:00 UTC)
    hour, minute = _parse_cron_hm(settings.feed_pull_cron)
    scheduler.add_job(
        feed_pull_job,
        trigger="cron",
        hour=hour,
        minute=minute,
        id="feed_pull",
        max_instances=1,
        coalesce=True,
        name="Threat feed pull",
    )

    return scheduler


# ---------------------------------------------------------------------------
# Job: incremental file scan
# ---------------------------------------------------------------------------

async def incremental_scan_job() -> None:
    """
    Walk monitored directories, diff against baselines, and push each
    changed file through the pipeline processor.
    """
    from sqlalchemy.ext.asyncio import AsyncSession

    from aegis.connectors.file_scan import FileScanConnector
    from aegis.pipeline.processor import process_alert

    dirs = _load_dirs()
    tier1: list[str] = dirs.get("tier1", [])
    tier2: list[str] = dirs.get("tier2", [])

    redis = get_redis_client()
    processed = 0
    errors = 0

    async with AsyncSession(engine) as session:
        connector = FileScanConnector(tier1=tier1, tier2=tier2, session=session)
        try:
            signals = await connector.fetch()
        except Exception as exc:
            log.error("scheduler.scan.fetch_failed", error=str(exc))
            await redis.aclose()
            return

        for signal in signals:
            try:
                alert = connector.normalize(signal)
                await process_alert(alert, session, redis)
                processed += 1
            except Exception as exc:
                log.warning(
                    "scheduler.scan.alert_failed",
                    path=signal.raw_data.get("file_path"),
                    error=str(exc),
                )
                errors += 1

    await redis.aclose()
    log.info(
        "scheduler.scan.complete",
        processed=processed,
        errors=errors,
    )


# ---------------------------------------------------------------------------
# Job: threat feed pull
# ---------------------------------------------------------------------------

async def feed_pull_job() -> None:
    """
    Download URLhaus + MalwareBazaar bulk CSVs and upsert into threat_intel.
    """
    from sqlalchemy.ext.asyncio import AsyncSession

    from aegis.connectors.threat_feed import sync as sync_feeds

    log.info("scheduler.feed_pull.start")
    async with AsyncSession(engine) as session:
        try:
            result = await sync_feeds(session)
            log.info(
                "scheduler.feed_pull.complete",
                urlhaus=result.urlhaus_upserted,
                malwarebazaar=result.malwarebazaar_upserted,
            )
        except Exception as exc:
            log.error("scheduler.feed_pull.failed", error=str(exc))


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _load_dirs() -> dict:
    """Load tier1/tier2/skip lists from directories.yaml."""
    try:
        with open(_DIRS_YAML) as f:
            return yaml.safe_load(f) or {}
    except Exception as exc:
        log.error("scheduler.dirs_load_failed", error=str(exc))
        return {}


def _parse_cron_hm(cron: str) -> tuple[int, int]:
    """
    Parse 'minute hour * * *' cron string → (hour, minute).
    Falls back to (2, 0) on parse failure.
    """
    try:
        parts = cron.strip().split()
        return int(parts[1]), int(parts[0])
    except Exception:
        return 2, 0

