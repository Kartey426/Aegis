"""
Connector base classes and shared data models.

All connectors implement the Connector ABC:
  - fetch()     → list[RawSignal]
  - normalize() → StandardAlert
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any


@dataclass
class RawSignal:
    """Unprocessed signal exactly as received from the source."""
    source_type: str
    raw_data: dict[str, Any]
    received_at: datetime = field(default_factory=datetime.utcnow)


@dataclass
class StandardAlert:
    """Normalized, source-agnostic alert that the pipeline operates on."""
    source_type: str
    alert_id: str
    received_at: datetime

    # File identity
    file_path: str
    file_hash: str
    hash_changed_from: str

    # Process context
    writer_process: str
    writer_pid: int
    writer_parent: str
    writer_parent_chain: list[str]

    # Structural metadata (populated by normalize())
    entropy: float
    file_type_magic: str
    file_extension: str
    type_mismatch: bool
    pe_imports: list[str]
    pe_new_sections: list[dict[str, Any]]
    extracted_domains: list[str]
    size_delta_bytes: int

    # Baseline comparison
    baseline_path: str
    first_seen: datetime
    modification_count: int


class Connector(ABC):
    """Abstract base for all signal connectors."""

    @abstractmethod
    def fetch(self) -> list[RawSignal]:
        """Pull raw signals from the source."""

    @abstractmethod
    def normalize(self, raw: RawSignal) -> StandardAlert:
        """Convert source-specific format to StandardAlert."""
