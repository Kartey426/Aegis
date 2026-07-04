"""
Deterministic file heuristic rules.

Runs before any classifier, API call, or agent. Pure Python, no LLM.
Returns a HeuristicVerdict that either closes the case immediately
(malicious from local feed) or escalates with pre-populated context
(suspicious) or passes through (unknown).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from aegis.connectors.base import StandardAlert

# Known-safe editor and shell processes that legitimately write shell configs.
KNOWN_SAFE_EDITORS: frozenset[str] = frozenset({"vim", "nano", "code", "nvim", "emacs", "gedit"})

# Known-safe processes that should not trigger parent-chain warnings.
KNOWN_SAFE_PROCESSES: frozenset[str] = frozenset({"bash", "zsh", "sh", "fish", "python", "python3"})

# Magic byte prefixes that identify PE executables.
PE_TYPES: frozenset[str] = frozenset({"application/x-dosexec", "application/x-msdownload"})

# PE import API names associated with common injection techniques.
INJECTION_APIS: frozenset[str] = frozenset({
    "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory",
    "CreateRemoteThread", "NtCreateThreadEx", "RtlCreateUserThread",
    "SetWindowsHookEx", "QueueUserAPC",
})

VerdictResult = Literal["malicious", "suspicious", "unknown"]


@dataclass
class HeuristicVerdict:
    result: VerdictResult
    confidence: float
    reason: str


def run_heuristics(alert: StandardAlert, threat_intel_hashes: frozenset[str] | None = None) -> HeuristicVerdict:
    """
    Run all deterministic rules against the alert in priority order.
    Returns the first matching verdict, or 'unknown' if none match.

    Args:
        alert:               Normalized alert from the connector.
        threat_intel_hashes: Optional set of confirmed-malicious hashes from
                             the local threat_intel table. Passed in by the
                             pipeline so this function stays pure (no DB calls).
                             If None, the feed-match rule is skipped.

    Verdict semantics:
        malicious  — feed-confirmed hash only. Pipeline closes immediately.
        suspicious — pattern matched. Pipeline escalates with reason as context.
        unknown    — no rule matched. Pipeline continues with zero prejudice.
    """

    # --- Rule 1: hash confirmed in local threat feed ---
    # Only rule that produces 'malicious' and closes the case immediately.
    # High confidence because the source is an authoritative external feed,
    # not a pattern match.
    if threat_intel_hashes and alert.file_hash in threat_intel_hashes:
        return HeuristicVerdict(
            result="malicious",
            confidence=0.95,
            reason="hash matched local threat intelligence feed",
        )

    # --- Rule 2: magic bytes don't match the file extension ---
    # A .jpg whose magic bytes say MZ (PE executable) is a classic payload
    # disguise. type_mismatch is pre-computed by the connector's normalize().
    if alert.type_mismatch:
        return HeuristicVerdict(
            result="suspicious",
            confidence=0.70,
            reason=(
                f"file type mismatch: magic bytes indicate '{alert.file_type_magic}' "
                f"but extension is '{alert.file_extension}'"
            ),
        )

    # --- Rule 3: executable appeared in a temp directory ---
    # Executables in /tmp or /var/tmp are almost always suspicious.
    # Legitimate installers unpack here, but they also show up in process
    # lineage — the agent has enough context to distinguish.
    if (
        alert.file_type_magic in PE_TYPES
        and any(tmp in alert.file_path for tmp in ("/tmp/", "/var/tmp/"))
    ):
        return HeuristicVerdict(
            result="suspicious",
            confidence=0.75,
            reason=f"executable appeared in temp directory: {alert.file_path}",
        )

    # --- Rule 4: SSH directory modified by a non-SSH process ---
    # Legitimate SSH operations (ssh-keygen, ssh-agent, sshd) are the only
    # expected writers. Anything else touching ~/.ssh is high signal.
    if "/.ssh/" in alert.file_path or alert.file_path.endswith("/.ssh"):
        writer = alert.writer_process.lower()
        if not any(safe in writer for safe in ("ssh", "scp", "sftp")):
            return HeuristicVerdict(
                result="suspicious",
                confidence=0.80,
                reason=(
                    f"SSH directory modified by unexpected process "
                    f"'{alert.writer_process}'"
                ),
            )

    # --- Rule 5: shell config modified by a non-editor process ---
    # .bashrc, .zshrc, .profile are common persistence targets. Editors and
    # shell sessions writing them are expected; anything else is not.
    _shell_configs = (".bashrc", ".zshrc", ".profile", ".bash_profile", ".zprofile")
    if any(alert.file_path.endswith(cfg) for cfg in _shell_configs):
        if alert.writer_process not in KNOWN_SAFE_EDITORS:
            return HeuristicVerdict(
                result="suspicious",
                confidence=0.65,
                reason=(
                    f"shell config '{alert.file_path}' modified by "
                    f"non-editor process '{alert.writer_process}'"
                ),
            )

    # --- Rule 6: cron/sudoers modified ---
    # These paths are persistence and privilege escalation targets. Any write
    # outside a known package manager or admin session is worth escalating.
    _persistence_paths = ("/etc/cron", "/etc/sudoers")
    if any(alert.file_path.startswith(p) for p in _persistence_paths):
        return HeuristicVerdict(
            result="suspicious",
            confidence=0.75,
            reason=(
                f"persistence/privilege path modified: '{alert.file_path}' "
                f"by '{alert.writer_process}'"
            ),
        )

    # --- Rule 7: high entropy on a brand-new file ---
    # Entropy > 7.5 on a file we've never seen before (modification_count == 0)
    # suggests a packed or encrypted payload was just dropped.
    # Does NOT apply to files we've seen before — legitimate binaries can have
    # high entropy in compressed resources.
    if alert.entropy > 7.5 and alert.modification_count == 0:
        return HeuristicVerdict(
            result="suspicious",
            confidence=0.60,
            reason=(
                f"new file with very high entropy ({alert.entropy:.2f}) — "
                "possible packed or encrypted payload"
            ),
        )

    # --- Rule 8: known injection APIs present in PE imports ---
    # If the file is a PE and imports APIs associated with process injection,
    # flag it regardless of where it appeared. The agent will weigh this
    # against the process context and hash reputation.
    if alert.pe_imports:
        flagged = [api for api in alert.pe_imports if api in INJECTION_APIS]
        if flagged:
            return HeuristicVerdict(
                result="suspicious",
                confidence=0.70,
                reason=f"PE imports injection APIs: {', '.join(flagged)}",
            )

    return HeuristicVerdict(result="unknown", confidence=0.0, reason="no heuristic matched")
