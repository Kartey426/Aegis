"""
File system scan connector.

fetch()     — delegates to walker.walk_monitored_dirs + walker.diff_against_baseline
              to get the list of changed paths, then wraps each in a RawSignal.
normalize() — calls hasher, extractor, and process attribution to build a
              fully-populated StandardAlert from a RawSignal.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from sqlalchemy.ext.asyncio import AsyncSession

from aegis.connectors.base import Connector, RawSignal, StandardAlert
from aegis.scanner import extractor, hasher, process, walker
from aegis.store.models import FileBaseline


class FileScanConnector(Connector):
    """
    Walks monitored directories, detects changed files via mtime+hash diff,
    produces one StandardAlert per changed file with process attribution.
    """

    def __init__(
        self,
        tier1: list[str],
        tier2: list[str],
        session: AsyncSession,
    ) -> None:
        self._tier1 = tier1
        self._tier2 = tier2
        self._session = session

    async def fetch(self) -> list[RawSignal]:
        """
        Walk monitored dirs and return one RawSignal per file whose hash
        changed since the last baseline. Delegates entirely to walker.py —
        no mtime logic here.
        """
        all_paths = walker.walk_monitored_dirs(self._tier1, self._tier2)
        changed = await walker.diff_against_baseline(all_paths, self._session)

        signals = []
        for path in changed:
            try:
                stat = path.stat()
            except OSError:
                continue
            signals.append(RawSignal(
                source_type="file_scan",
                raw_data={"file_path": str(path)},
                received_at=datetime.utcfromtimestamp(stat.st_mtime),
            ))
        return signals

    def normalize(self, raw: RawSignal) -> StandardAlert:
        """
        Build a fully-populated StandardAlert from a RawSignal:
          1. Hash the file (SHA-256)
          2. Compute entropy + magic bytes
          3. Extract PE imports, sections, domain strings
          4. Attempt process attribution via /proc
          5. Load baseline row for comparison fields
        """
        path = Path(raw.raw_data["file_path"])

        file_hash = hasher.sha256(path)
        entropy = hasher.shannon_entropy(path)
        magic = hasher.magic_bytes(path)
        extension = path.suffix.lstrip(".")

        features = extractor.extract_features(path)
        proc_info = process.get_writer_process(str(path))

        # Baseline fields — the connector's caller (pipeline/processor) is
        # responsible for loading and passing these; here we default safely.
        return StandardAlert(
            source_type="file_scan",
            alert_id=str(uuid.uuid4()),
            received_at=raw.received_at,
            file_path=str(path),
            file_hash=file_hash,
            hash_changed_from="",       # pipeline fills from DB lookup
            writer_process=proc_info.name if proc_info else "unknown",
            writer_pid=proc_info.pid if proc_info else 0,
            writer_parent=proc_info.parent_name if proc_info else "unknown",
            writer_parent_chain=proc_info.lineage if proc_info else [],
            entropy=entropy,
            file_type_magic=magic,
            file_extension=extension,
            type_mismatch=_is_type_mismatch(magic, extension),
            pe_imports=features.pe_imports,
            pe_new_sections=features.pe_sections,
            extracted_domains=features.extracted_domains,
            size_delta_bytes=0,         # pipeline fills by comparing to baseline
            baseline_path=str(path),
            first_seen=raw.received_at,
            modification_count=0,       # pipeline fills from FileBaseline.seen_count
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

_PE_MIME_TYPES = frozenset({"application/x-dosexec", "application/x-msdownload"})
_IMAGE_EXTENSIONS = frozenset({"jpg", "jpeg", "png", "gif", "bmp", "webp", "ico"})
_SCRIPT_EXTENSIONS = frozenset({"py", "sh", "rb", "pl", "js", "vbs", "ps1"})

def _is_type_mismatch(magic: str, extension: str) -> bool:
    """
    Return True if the magic-byte type is inconsistent with the extension.
    Conservative: only flags the clearest mismatches (executable disguised
    as image/script, or vice versa).
    """
    ext = extension.lower()
    if magic in _PE_MIME_TYPES and ext in _IMAGE_EXTENSIONS:
        return True
    if magic.startswith("text/") and ext in ("exe", "dll", "so"):
        return True
    return False

