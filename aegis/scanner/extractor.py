"""
Static feature extraction for PE files and binary strings.

Extracts PE imports, section metadata, embedded domain strings, and IP
strings from a file without executing it.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

# Regex for printable ASCII strings (min 4 chars) — same as GNU `strings`
_STRINGS_RE = re.compile(rb"[\x20-\x7e]{4,}")

# Domain pattern: labels separated by dots, known TLD at the end.
# Intentionally conservative — avoids matching version strings like "1.2.3.4"
_DOMAIN_RE = re.compile(
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:com|net|org|io|co|gov|edu|ru|cn|de|uk|info|biz|xyz|top|site|online|tk|ml|ga|cf)",
    re.IGNORECASE,
)

# IPv4 addresses
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b"
)

# Private/loopback ranges to filter out — not useful as IOCs
_PRIVATE_IP_RE = re.compile(
    r"^(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.0\.0\.0|255\.255\.255\.255)"
)

_CHUNK = 65_536


@dataclass
class ExtractedFeatures:
    is_pe: bool = False
    pe_imports: list[str] = field(default_factory=list)
    pe_sections: list[dict] = field(default_factory=list)
    extracted_domains: list[str] = field(default_factory=list)
    extracted_ips: list[str] = field(default_factory=list)


def extract_features(path: Path) -> ExtractedFeatures:
    """
    Extract static features from the file at path:
    - PE imports and section entropy (if PE)
    - Embedded domain strings
    - Embedded IP strings
    """
    features = ExtractedFeatures()

    raw = _read_bytes(path)
    if not raw:
        return features

    # PE analysis (Windows executables start with MZ magic bytes)
    if raw[:2] == b"MZ":
        features.is_pe = True
        features.pe_imports = _pe_imports_from_bytes(raw)
        features.pe_sections = _pe_sections_from_bytes(raw)

    # String extraction runs on all file types
    printable = _extract_printable_strings(raw)
    features.extracted_domains = _find_domains(printable)
    features.extracted_ips = _find_ips(printable)

    return features


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _read_bytes(path: Path) -> bytes:
    """Read file contents in chunks; return empty bytes on any I/O error."""
    try:
        chunks = []
        with path.open("rb") as f:
            for chunk in iter(lambda: f.read(_CHUNK), b""):
                chunks.append(chunk)
        return b"".join(chunks)
    except OSError:
        return b""


def _extract_printable_strings(data: bytes) -> list[str]:
    """Return all printable ASCII strings (≥4 chars) found in data."""
    return [m.group(0).decode("ascii", errors="replace") for m in _STRINGS_RE.finditer(data)]


def _find_domains(strings: list[str]) -> list[str]:
    """Extract unique domain strings, deduped and lowercased."""
    found: set[str] = set()
    for s in strings:
        for match in _DOMAIN_RE.finditer(s):
            found.add(match.group(0).lower())
    return sorted(found)


def _find_ips(strings: list[str]) -> list[str]:
    """Extract unique public IPv4 addresses (private ranges excluded)."""
    found: set[str] = set()
    for s in strings:
        for match in _IPV4_RE.finditer(s):
            ip = match.group(0)
            if not _PRIVATE_IP_RE.match(ip):
                found.add(ip)
    return sorted(found)


def _section_entropy(data: bytes) -> float:
    """Shannon entropy (0-8) of a byte sequence."""
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _pe_imports_from_bytes(raw: bytes) -> list[str]:
    """Return imported function names from a PE file's import table."""
    try:
        import pefile
        pe = pefile.PE(data=raw, fast_load=False)
        imports: list[str] = []
        if not hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
            return imports
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            for imp in entry.imports:
                if imp.name:
                    imports.append(imp.name.decode("utf-8", errors="replace"))
        return imports
    except Exception:
        return []


def _pe_sections_from_bytes(raw: bytes) -> list[dict]:
    """Return section metadata (name, virtual_size, raw_size, entropy) per section."""
    try:
        import pefile
        pe = pefile.PE(data=raw, fast_load=False)
        sections = []
        for section in pe.sections:
            data = section.get_data()
            sections.append({
                "name": section.Name.rstrip(b"\x00").decode("utf-8", errors="replace"),
                "virtual_size": section.Misc_VirtualSize,
                "raw_size": section.SizeOfRawData,
                "entropy": _section_entropy(data),
            })
        return sections
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Public single-concern helpers (used by tests and the connector directly)
# ---------------------------------------------------------------------------

def extract_pe_imports(path: Path) -> list[str]:
    """Return the list of imported function names from a PE file."""
    return _pe_imports_from_bytes(_read_bytes(path))


def extract_pe_sections(path: Path) -> list[dict]:
    """Return section metadata (name, size, entropy) for each PE section."""
    return _pe_sections_from_bytes(_read_bytes(path))


def extract_domain_strings(path: Path) -> list[str]:
    """Extract domain-like strings from the file's printable string content."""
    raw = _read_bytes(path)
    return _find_domains(_extract_printable_strings(raw))

