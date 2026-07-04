"""
Structlog setup. Call configure_logging() once at application startup.

Output:
  - Always writes JSON to a rotating file (aegis.log, max 10 MB, 5 backups).
  - In development (LOG_DEV=true) also writes colored human-readable output
    to stdout. In production, stdout is suppressed — only the file gets output.

Log level is controlled by the LOG_LEVEL env var (default INFO).
"""

from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path

import structlog

# Where logs land on disk. Override via LOG_FILE env var if needed.
_DEFAULT_LOG_FILE = Path("logs/aegis.log")
_MAX_BYTES = 10 * 1024 * 1024  # 10 MB per file
_BACKUP_COUNT = 5               # keep aegis.log + 5 rotated copies → max 60 MB total


def _shared_processors() -> list:
    """Processors that run on every log record regardless of renderer."""
    return [
        structlog.stdlib.add_log_level,           # adds "level" key
        structlog.stdlib.add_logger_name,          # adds "logger" key
        structlog.processors.TimeStamper(fmt="iso", utc=True),  # ISO-8601 UTC timestamp
        structlog.processors.StackInfoRenderer(),  # renders stack_info if present
        structlog.processors.format_exc_info,      # renders exc_info to string
    ]


def configure_logging(
    log_level: str = "INFO",
    log_file: Path = _DEFAULT_LOG_FILE,
    dev: bool = False,
) -> None:
    """
    Configure structlog + stdlib logging.

    Args:
        log_level:  Minimum level to emit (DEBUG / INFO / WARNING / ERROR).
        log_file:   Path to the rotating log file. Parent dirs are created.
        dev:        If True, also emit pretty colored output to stdout.
    """
    log_file.parent.mkdir(parents=True, exist_ok=True)
    level = getattr(logging, log_level.upper(), logging.INFO)

    # --- stdlib handler: rotating file, always on ---
    file_handler = logging.handlers.RotatingFileHandler(
        filename=log_file,
        maxBytes=_MAX_BYTES,
        backupCount=_BACKUP_COUNT,
        encoding="utf-8",
    )
    file_handler.setLevel(level)

    handlers: list[logging.Handler] = [file_handler]

    # --- stdlib handler: stdout, dev mode only ---
    if dev:
        stream_handler = logging.StreamHandler(sys.stdout)
        stream_handler.setLevel(level)
        handlers.append(stream_handler)

    logging.basicConfig(
        format="%(message)s",   # structlog owns formatting; stdlib just passes through
        level=level,
        handlers=handlers,
        force=True,             # override any handlers set before this call
    )

    # Quiet noisy third-party loggers
    for noisy in ("httpx", "httpcore", "asyncio", "sqlalchemy.engine"):
        logging.getLogger(noisy).setLevel(logging.WARNING)

    # --- structlog configuration ---
    structlog.configure(
        processors=[
            *_shared_processors(),
            # Hand off to stdlib; stdlib then dispatches to our handlers above.
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )

    # Tell stdlib's formatter how to render each handler's output.
    json_formatter = structlog.stdlib.ProcessorFormatter(
        processor=structlog.processors.JSONRenderer(),
        foreign_pre_chain=_shared_processors(),
    )
    file_handler.setFormatter(json_formatter)

    if dev:
        dev_formatter = structlog.stdlib.ProcessorFormatter(
            processor=structlog.dev.ConsoleRenderer(colors=True),
            foreign_pre_chain=_shared_processors(),
        )
        # handlers[-1] is the stream handler when dev=True
        handlers[-1].setFormatter(dev_formatter)

