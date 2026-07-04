"""
One-time baseline scan script.

Walks all monitored directories from directories.yaml and populates the
file_baselines table with the current state of every file. Run once
before starting the daemon so that subsequent scans have a baseline to diff against.

Usage:
    python scripts/baseline_scan.py
"""

from __future__ import annotations

import asyncio


async def main() -> None:
    """Walk monitored dirs and insert baseline rows into file_baselines."""
    raise NotImplementedError


if __name__ == "__main__":
    asyncio.run(main())
