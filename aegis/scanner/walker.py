"""
Directory walker.

Walks monitored directories from directories.yaml, compares current mtime
against the stored baseline in Postgres, and yields changed file paths.
"""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.store.models import FileBaseline


def _expand(raw: str) -> Path:
    """Expand ~ and resolve env vars in a directory path from config."""
    return Path(raw).expanduser().resolve()


def walk_monitored_dirs(tier1: list[str], tier2: list[str]) -> list[Path]:
    """
    Walk tier1 and tier2 directories and return paths of all files found.
    Skips symlinks and unreadable paths.
    """
    found: list[Path] = []
    for raw_dir in tier1 + tier2:
        root = _expand(raw_dir)
        if not root.is_dir():
            continue
        for path in root.rglob("*"):
            if path.is_symlink() or not path.is_file():
                continue
            try:
                path.stat()  # confirm readable; raises PermissionError if not
                found.append(path)
            except OSError:
                continue
    return found


async def diff_against_baseline(
    paths: list[Path],
    session: AsyncSession,
) -> list[Path]:
    """
    Compare each path's current mtime against file_baselines.last_seen.
    Returns only paths whose mtime is newer than the stored baseline,
    or paths that have no baseline row yet (first time seen).
    """
    if not paths:
        return []

    str_paths = [str(p) for p in paths]

    result = await session.execute(
        select(FileBaseline.file_path, FileBaseline.last_seen)
        .where(FileBaseline.file_path.in_(str_paths))
    )
    baseline_map: dict[str, float] = {
        row.file_path: row.last_seen.timestamp()
        for row in result
    }

    changed: list[Path] = []
    for path in paths:
        try:
            current_mtime = path.stat().st_mtime
        except OSError:
            continue
        last_seen = baseline_map.get(str(path))
        # No baseline row → new file; mtime newer → content may have changed
        if last_seen is None or current_mtime > last_seen:
            changed.append(path)

    return changed

