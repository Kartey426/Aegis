"""
/proc-based process attribution.

Given a file path, attempts to identify which process currently has it open
by scanning /proc/*/fd. Also walks the parent chain via /proc/<pid>/status
to build the full process lineage.

This is best-effort: the writing process may have already exited by the time
we check. Auditd integration is the Phase 2 upgrade path.

One attribution attempt per file change event — we do not track every
intermediate write between scans. The alerts table stores one row per
scan-cycle detection; modification_count on file_baselines accumulates over time.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

# Maximum depth when walking the parent chain (avoids infinite loops on PID
# namespace edge cases)
_MAX_LINEAGE_DEPTH = 20


@dataclass
class ProcessInfo:
    pid: int
    name: str
    parent_pid: int
    parent_name: str
    lineage: list[str] = field(default_factory=list)  # immediate parent → PID 1


def get_writer_process(file_path: str) -> ProcessInfo | None:
    """
    Scan /proc/*/fd to find a process that has file_path open for writing.
    Returns None on non-Linux systems or if no matching process is found
    (process already exited — this is the common case for fast writers).
    """
    if sys.platform != "linux":
        return None

    target = str(Path(file_path).resolve())

    for pid_entry in Path("/proc").iterdir():
        if not pid_entry.name.isdigit():
            continue
        pid = int(pid_entry.name)
        fd_dir = pid_entry / "fd"
        try:
            for fd_path in fd_dir.iterdir():
                try:
                    resolved = os.readlink(fd_path)
                except OSError:
                    continue
                if resolved == target:
                    name = _read_proc_name(pid)
                    parent_pid = _read_parent_pid(pid)
                    parent_name = _read_proc_name(parent_pid) if parent_pid else "unknown"
                    lineage = walk_parent_chain(parent_pid) if parent_pid else []
                    return ProcessInfo(
                        pid=pid,
                        name=name,
                        parent_pid=parent_pid or 0,
                        parent_name=parent_name,
                        lineage=lineage,
                    )
        except (PermissionError, FileNotFoundError):
            # Process exited or we lack permission — skip silently
            continue

    return None


def walk_parent_chain(pid: int) -> list[str]:
    """
    Walk /proc/<pid>/status PPid fields upward toward PID 1.
    Returns process names from the given PID's parent up to init.
    Stops at PID 1, PID 0, or _MAX_LINEAGE_DEPTH to avoid loops.
    """
    if sys.platform != "linux":
        return []

    chain: list[str] = []
    current = pid
    seen: set[int] = set()

    for _ in range(_MAX_LINEAGE_DEPTH):
        if current in (0, 1) or current in seen:
            break
        seen.add(current)
        name = _read_proc_name(current)
        chain.append(name)
        parent = _read_parent_pid(current)
        if parent is None:
            break
        current = parent

    return chain


# ---------------------------------------------------------------------------
# /proc parsing helpers
# ---------------------------------------------------------------------------

def _read_proc_name(pid: int) -> str:
    """Read the process name from /proc/<pid>/comm. Returns 'unknown' on failure."""
    try:
        return (Path("/proc") / str(pid) / "comm").read_text().strip()
    except OSError:
        return "unknown"


def _read_parent_pid(pid: int) -> int | None:
    """
    Parse PPid from /proc/<pid>/status.
    Returns None if the file is unreadable (process exited).
    """
    try:
        status = (Path("/proc") / str(pid) / "status").read_text()
        for line in status.splitlines():
            if line.startswith("PPid:"):
                return int(line.split(":", 1)[1].strip())
    except OSError:
        pass
    return None

