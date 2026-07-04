"""
PII redaction layer.

Strips anything that could identify a user or internal system before
content reaches an LLM API call.

Patterns redacted:
  - Email addresses           → <email_redacted>
  - Unix/Windows absolute paths with usernames
      /home/<user>/...        → /home/<user_redacted>/...
      /Users/<user>/...       → /Users/<user_redacted>/...
      C:\\Users\\<user>\\...   → C:\\Users\\<user_redacted>\\...
  - Short hostname-like tokens (internal.corp, host.local)
                              → <hostname_redacted>
  - Windows %USERNAME% style env vars → <user_redacted>

The path *structure* is preserved so the LLM can still reason about
which directory class is involved (e.g. .ssh/, crontab, /tmp).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass
class RedactionReport:
    """Audit record of what was redacted and how."""
    original_fields: list[str] = field(default_factory=list)
    redacted_fields: list[str] = field(default_factory=list)
    replacements: dict[str, str] = field(default_factory=dict)  # original → placeholder


# ── compiled patterns (compiled once at import time) ──────────────────────────

_EMAIL = re.compile(
    r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"
)

# /home/<user>/ or /Users/<user>/
_UNIX_HOME = re.compile(
    r"((?:/home|/Users)/)[^/\s]+(/)"
)

# C:\Users\<user>\
_WIN_HOME = re.compile(
    r"((?:[A-Za-z]:\\\\?|[A-Za-z]:\\)Users\\\\?)[^\\\s]+(\\\\\.?|\\)",
    re.IGNORECASE,
)

# hostname.internal / hostname.local / hostname.corp (not plain domains like google.com)
_INTERNAL_HOST = re.compile(
    r"\b[a-zA-Z0-9\-]{3,}\.(internal|local|corp|lan|intranet|home)\b",
    re.IGNORECASE,
)

# Windows %USERNAME% or %USERDOMAIN%
_WIN_ENV = re.compile(r"%(?:USERNAME|USERDOMAIN|COMPUTERNAME)%", re.IGNORECASE)


# ── public API ────────────────────────────────────────────────────────────────

def redact(payload: dict) -> tuple[dict, RedactionReport]:
    """
    Return a shallow copy of payload with PII replaced by safe placeholders.
    Only string values (and lists of strings) are processed; nested dicts
    are recursed into.

    Returns (redacted_payload, report).
    """
    report = RedactionReport()
    out = _redact_value(payload, report, field_path="root")
    return out, report


def redact_string(text: str) -> tuple[str, dict[str, str]]:
    """
    Redact a single string. Returns (redacted_text, replacements_dict).
    Useful for redacting LLM reasoning text before storing in Postgres.
    """
    replacements: dict[str, str] = {}
    result = _apply_patterns(text, replacements)
    return result, replacements


# ── internals ─────────────────────────────────────────────────────────────────

def _redact_value(value: object, report: RedactionReport, field_path: str) -> object:
    if isinstance(value, str):
        redacted = _apply_patterns(value, report.replacements)
        if redacted != value:
            report.original_fields.append(field_path)
            report.redacted_fields.append(field_path)
        return redacted
    if isinstance(value, list):
        return [_redact_value(item, report, f"{field_path}[]") for item in value]
    if isinstance(value, dict):
        return {
            k: _redact_value(v, report, f"{field_path}.{k}")
            for k, v in value.items()
        }
    return value


def _apply_patterns(text: str, replacements: dict[str, str]) -> str:
    # Email
    def _replace_email(m: re.Match) -> str:
        key = m.group(0)
        replacements[key] = "<email_redacted>"
        return "<email_redacted>"

    # Unix home path — keep directory structure, redact username only
    def _replace_unix_home(m: re.Match) -> str:
        original = m.group(0)
        redacted = m.group(1) + "<user_redacted>" + m.group(2)
        replacements[original] = redacted
        return redacted

    # Windows home path
    def _replace_win_home(m: re.Match) -> str:
        original = m.group(0)
        redacted = m.group(1) + "<user_redacted>" + m.group(2)
        replacements[original] = redacted
        return redacted

    # Internal hostname
    def _replace_host(m: re.Match) -> str:
        key = m.group(0)
        replacements[key] = "<hostname_redacted>"
        return "<hostname_redacted>"

    # Windows env var
    def _replace_env(m: re.Match) -> str:
        key = m.group(0)
        replacements[key] = "<user_redacted>"
        return "<user_redacted>"

    text = _EMAIL.sub(_replace_email, text)
    text = _UNIX_HOME.sub(_replace_unix_home, text)
    text = _WIN_HOME.sub(_replace_win_home, text)
    text = _INTERNAL_HOST.sub(_replace_host, text)
    text = _WIN_ENV.sub(_replace_env, text)
    return text

