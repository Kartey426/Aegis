"""
Metadata scoring function for file signals.

Replaces an ML classifier for the file-scan connector. A hand-tuned,
weighted combination of heuristic signals that produces a float confidence
score in [0, 1].

Score interpretation (thresholds from settings):
  >= 0.8  → escalate to agent layer
  <= 0.2  → close as benign (only when heuristic is 'unknown')
  else    → ambiguous, escalate to agent layer

Weights:
  heuristic confidence          up to +0.40  (scaled from verdict confidence)
  type_mismatch                      +0.25
  entropy > 7.0                      +0.20  (> 6.5: +0.10)
  injection API in PE imports        +0.20  (capped, additive per API up to 3)
  new PE sections                    +0.10
  new file dropped in /tmp           +0.10
  suspicious writer parent           +0.10
  domain age < 30 days               +0.10  (requires whois enrichment)

Total possible weight > 1.0 intentionally; min(score, 1.0) clamps output.
"""

from __future__ import annotations

from dataclasses import dataclass

from aegis.connectors.base import StandardAlert
from aegis.heuristics.file_rules import (
    HeuristicVerdict,
    INJECTION_APIS,
)

# Processes that are commonly abused to drop/modify files but are not
# themselves editors (i.e. suspicious when they appear as the writer).
_SUSPICIOUS_PARENTS: frozenset[str] = frozenset({
    "curl", "wget", "python", "python3", "powershell", "pwsh",
    "cmd", "wscript", "cscript", "mshta", "regsvr32", "rundll32",
    "certutil", "bitsadmin", "nc", "ncat", "netcat",
})

# Temporary/volatile directories where new executables are suspicious.
_TMP_PREFIXES: tuple[str, ...] = ("/tmp/", "/var/tmp/", "/dev/shm/")


@dataclass
class ScorerResult:
    score: float                  # [0, 1]
    contributing_factors: list[str]


def metadata_score(
    alert: StandardAlert,
    heuristic: HeuristicVerdict,
    domain_ages: dict[str, int | None] | None = None,
) -> ScorerResult:
    """
    Compute a weighted suspicion score.

    Parameters
    ----------
    alert:
        Normalized alert from the connector.
    heuristic:
        Verdict from ``run_heuristics()``.  If result is 'malicious' the
        score is immediately clamped to 1.0.
    domain_ages:
        Optional mapping of domain → age_days from WHOIS enrichment.
        Domains with age_days < 30 (or age unknown but domain present) add
        weight.  Pass None / empty dict to skip this signal.
    """
    factors: list[str] = []
    score = 0.0

    # ------------------------------------------------------------------
    # Hard override: if heuristics already confirmed malicious, short-circuit
    # ------------------------------------------------------------------
    if heuristic.result == "malicious":
        return ScorerResult(score=1.0, contributing_factors=[heuristic.reason])

    # ------------------------------------------------------------------
    # Heuristic contribution: scale its confidence into 0–0.40 band so it
    # anchors the score without dominating every other signal.
    # ------------------------------------------------------------------
    if heuristic.result == "suspicious" and heuristic.confidence > 0:
        contribution = heuristic.confidence * 0.40
        score += contribution
        factors.append(f"heuristic({heuristic.reason}, conf={heuristic.confidence:.2f})")

    # ------------------------------------------------------------------
    # Structural signals
    # ------------------------------------------------------------------
    if alert.type_mismatch:
        score += 0.25
        factors.append("type_mismatch")

    if alert.entropy > 7.0:
        score += 0.20
        factors.append(f"high_entropy({alert.entropy:.2f})")
    elif alert.entropy > 6.5:
        score += 0.10
        factors.append(f"elevated_entropy({alert.entropy:.2f})")

    # Injection APIs: additive up to 3 unique APIs, 0.07 each (max 0.21→capped)
    flagged_apis = [api for api in alert.pe_imports if api in INJECTION_APIS]
    if flagged_apis:
        api_weight = min(len(flagged_apis), 3) * 0.07
        score += api_weight
        factors.append(f"injection_apis({', '.join(flagged_apis[:3])})")

    if alert.pe_new_sections:
        score += 0.10
        section_names = [s.get("name", "?") for s in alert.pe_new_sections]
        factors.append(f"new_pe_sections({', '.join(section_names)})")

    # New file (never seen before) dropped in a temp/volatile directory
    if (
        alert.modification_count == 0
        and any(alert.file_path.startswith(p) for p in _TMP_PREFIXES)
    ):
        score += 0.10
        factors.append("new_file_in_tmp")

    # ------------------------------------------------------------------
    # Process context
    # ------------------------------------------------------------------
    if alert.writer_process in _SUSPICIOUS_PARENTS:
        score += 0.10
        factors.append(f"suspicious_writer({alert.writer_process})")

    # ------------------------------------------------------------------
    # Domain age (requires prior WHOIS enrichment)
    # ------------------------------------------------------------------
    if domain_ages:
        young_domains = [
            d for d, age in domain_ages.items()
            if age is not None and age < 30
        ]
        if young_domains:
            score += 0.10
            factors.append(f"young_domains({', '.join(young_domains[:3])})")

    return ScorerResult(score=min(score, 1.0), contributing_factors=factors)

