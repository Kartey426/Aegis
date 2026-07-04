"""Unit tests for heuristic rules."""

from __future__ import annotations

from datetime import datetime

import pytest

from aegis.connectors.base import StandardAlert
from aegis.heuristics.file_rules import HeuristicVerdict, run_heuristics


def _alert(**overrides) -> StandardAlert:
    """Build a minimal benign StandardAlert, overriding fields as needed."""
    defaults = dict(
        source_type="file_scan",
        alert_id="test-id",
        received_at=datetime.utcnow(),
        file_path="/usr/bin/somebin",
        file_hash="abc123",
        hash_changed_from="def456",
        writer_process="vim",
        writer_pid=1234,
        writer_parent="bash",
        writer_parent_chain=["bash"],
        entropy=4.0,
        file_type_magic="application/x-executable",
        file_extension="",
        type_mismatch=False,
        pe_imports=[],
        pe_new_sections=[],
        extracted_domains=[],
        size_delta_bytes=0,
        baseline_path="/usr/bin/somebin",
        first_seen=datetime.utcnow(),
        modification_count=1,
    )
    defaults.update(overrides)
    return StandardAlert(**defaults)


# ---------------------------------------------------------------------------
# Rule 1: local threat feed hash match → malicious
# ---------------------------------------------------------------------------

def test_local_feed_hash_match_is_malicious():
    alert = _alert(file_hash="deadbeef")
    verdict = run_heuristics(alert, threat_intel_hashes=frozenset({"deadbeef"}))
    assert verdict.result == "malicious"
    assert verdict.confidence >= 0.90


def test_hash_not_in_feed_does_not_match():
    alert = _alert(file_hash="clean123")
    verdict = run_heuristics(alert, threat_intel_hashes=frozenset({"deadbeef"}))
    assert verdict.result != "malicious"


def test_no_feed_provided_skips_rule():
    alert = _alert(file_hash="deadbeef")
    verdict = run_heuristics(alert, threat_intel_hashes=None)
    assert verdict.result != "malicious"


# ---------------------------------------------------------------------------
# Rule 2: type mismatch (.jpg with MZ magic bytes)
# ---------------------------------------------------------------------------

def test_type_mismatch_is_suspicious():
    alert = _alert(
        file_type_magic="application/x-dosexec",
        file_extension="jpg",
        type_mismatch=True,
    )
    verdict = run_heuristics(alert)
    assert verdict.result == "suspicious"
    assert "mismatch" in verdict.reason.lower()


def test_no_type_mismatch_passes_through():
    alert = _alert(type_mismatch=False)
    verdict = run_heuristics(alert)
    assert verdict.result != "suspicious" or "mismatch" not in verdict.reason.lower()


# ---------------------------------------------------------------------------
# Rule 3: executable in /tmp
# ---------------------------------------------------------------------------

def test_executable_in_tmp_is_suspicious():
    alert = _alert(
        file_path="/tmp/evil.exe",
        file_type_magic="application/x-dosexec",
    )
    verdict = run_heuristics(alert)
    assert verdict.result == "suspicious"
    assert "temp" in verdict.reason.lower()


def test_non_executable_in_tmp_passes_through():
    alert = _alert(
        file_path="/tmp/notes.txt",
        file_type_magic="text/plain",
    )
    verdict = run_heuristics(alert)
    assert verdict.result == "unknown"


# ---------------------------------------------------------------------------
# Rule 4: SSH directory modified by unexpected process
# ---------------------------------------------------------------------------

def test_ssh_dir_modified_by_python_is_suspicious():
    alert = _alert(
        file_path="/home/user/.ssh/authorized_keys",
        writer_process="python3",
    )
    verdict = run_heuristics(alert)
    assert verdict.result == "suspicious"
    assert "ssh" in verdict.reason.lower()


def test_ssh_dir_modified_by_ssh_keygen_passes():
    alert = _alert(
        file_path="/home/user/.ssh/id_rsa.pub",
        writer_process="ssh-keygen",
    )
    verdict = run_heuristics(alert)
    assert verdict.result != "suspicious" or "ssh" not in verdict.reason.lower()


# ---------------------------------------------------------------------------
# Rule 5: shell config modified by non-editor
# ---------------------------------------------------------------------------

def test_bashrc_modified_by_curl_is_suspicious():
    alert = _alert(
        file_path="/home/user/.bashrc",
        writer_process="curl",
    )
    verdict = run_heuristics(alert)
    assert verdict.result == "suspicious"
    assert "shell config" in verdict.reason.lower()


def test_bashrc_modified_by_vim_is_unknown():
    alert = _alert(
        file_path="/home/user/.bashrc",
        writer_process="vim",
    )
    verdict = run_heuristics(alert)
    # vim is in KNOWN_SAFE_EDITORS — should not trigger this rule
    assert verdict.result == "unknown"


# ---------------------------------------------------------------------------
# Rule 7: high entropy new file
# ---------------------------------------------------------------------------

def test_high_entropy_new_file_is_suspicious():
    alert = _alert(entropy=7.8, modification_count=0)
    verdict = run_heuristics(alert)
    assert verdict.result == "suspicious"
    assert "entropy" in verdict.reason.lower()


def test_high_entropy_existing_file_passes_through():
    # Compressed resources in known binaries can have high entropy — only
    # flag new files
    alert = _alert(entropy=7.8, modification_count=5)
    verdict = run_heuristics(alert)
    assert verdict.result == "unknown"


# ---------------------------------------------------------------------------
# Rule 8: injection APIs in PE imports
# ---------------------------------------------------------------------------

def test_injection_api_imports_are_suspicious():
    alert = _alert(pe_imports=["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"])
    verdict = run_heuristics(alert)
    assert verdict.result == "suspicious"
    assert "injection" in verdict.reason.lower()


def test_benign_imports_pass_through():
    alert = _alert(pe_imports=["CreateFileW", "ReadFile", "CloseHandle"])
    verdict = run_heuristics(alert)
    assert verdict.result == "unknown"


# ---------------------------------------------------------------------------
# Guarantee: suspicious != malicious
# ---------------------------------------------------------------------------

def test_suspicious_is_not_malicious():
    alert = _alert(entropy=7.8, modification_count=0)
    verdict = run_heuristics(alert)
    assert verdict.result == "suspicious"
    assert verdict.result != "malicious"


# ---------------------------------------------------------------------------
# Baseline: clean file returns unknown
# ---------------------------------------------------------------------------

def test_clean_file_returns_unknown():
    alert = _alert()
    verdict = run_heuristics(alert)
    assert verdict.result == "unknown"
    assert verdict.confidence == 0.0

