"""
File hashing and entropy calculation.

Computes SHA-256, Shannon entropy, and reads magic bytes without loading
full file content into memory.
"""

from __future__ import annotations

import math
from collections import Counter
from hashlib import sha256 as _sha256
from pathlib import Path

_CHUNK = 65_536  # 64 KB read chunks — avoids loading entire file into memory


def sha256(path: Path) -> str:
    """Return the hex-encoded SHA-256 digest of the file at path."""
    h = _sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()


def shannon_entropy(path: Path) -> float:
    """
    Compute Shannon entropy (0.0-8.0) of the file's byte distribution.
    Values above ~7.2 suggest encryption or packing.
    Returns 0.0 for empty files.
    """
    counts: Counter[int] = Counter()
    total = 0
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(_CHUNK), b""):
            counts.update(chunk)
            total += len(chunk)
    if total == 0:
        return 0.0
    return -sum(
        (c / total) * math.log2(c / total)
        for c in counts.values()
    )


def magic_bytes(path: Path) -> str:
    """
    Return the MIME/magic type string identified from the file's header bytes.
    Uses python-magic; falls back to 'application/octet-stream' on error.
    """
    try:
        import magic
        return magic.from_file(str(path), mime=True)
    except Exception:
        return "application/octet-stream"
