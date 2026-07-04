"""
Correlation agent — deterministic Postgres query + formatter.

Fetches recent alert history for the same writer process and file path,
then formats it as a structured block ready for injection into the
decision agent prompt.

No LLM call here. The value is giving the decision LLM enough context
to recognise multi-file campaigns:
  python.exe modified /usr/bin/ls      (entropy 7.8, new PE section)
  python.exe modified /etc/crontab     (modification_count was 0)
  python.exe modified ~/.bashrc        (type_mismatch=true)
  ← current: python.exe → ~/.ssh/authorized_keys

A 7B model can confidently call that malicious. Without this context it
would only see the last alert in isolation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Any

from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.connectors.base import StandardAlert
from aegis.store.models import Alert

# How far back to look for related alerts
_PROCESS_WINDOW_MINUTES = 30
_PATH_WINDOW_HOURS = 24
# Max rows fetched per query (keeps prompt size bounded)
_MAX_PROCESS_ALERTS = 10
_MAX_PATH_ALERTS = 5


@dataclass
class CorrelationContext:
    # Recent alerts from the same writer process
    same_writer_alerts: list[dict[str, Any]] = field(default_factory=list)
    # Prior alerts touching the same file path
    same_path_alerts: list[dict[str, Any]] = field(default_factory=list)
    # Aggregates
    same_writer_count_30d: int = 0
    hash_seen_before: bool = False
    hash_prior_count: int = 0
    # Human-readable summary injected into the prompt
    formatted: str = ""


async def build_correlation_context(
    alert: StandardAlert,
    session: AsyncSession,
) -> CorrelationContext:
    """
    Query Postgres for recent history related to this alert's writer
    process and file path. Returns a populated CorrelationContext.
    """
    ctx = CorrelationContext()
    now = datetime.now(tz=timezone.utc)

    # ── same writer process, last 30 min ─────────────────────────────────
    process_cutoff = now - timedelta(minutes=_PROCESS_WINDOW_MINUTES)
    rows = (await session.scalars(
        select(Alert)
        .where(
            Alert.writer_process == alert.writer_process,
            Alert.received_at >= process_cutoff,
        )
        .order_by(desc(Alert.received_at))
        .limit(_MAX_PROCESS_ALERTS)
    )).all()

    ctx.same_writer_alerts = [_row_to_dict(r) for r in rows]

    # 30-day count (for broader trend)
    ctx.same_writer_count_30d = await session.scalar(
        select(func.count(Alert.id)).where(
            Alert.writer_process == alert.writer_process,
            Alert.received_at >= now - timedelta(days=30),
        )
    ) or 0

    # ── same file path, last 24 h ─────────────────────────────────────────
    import hashlib
    path_hash = hashlib.sha256(alert.file_path.encode()).hexdigest()
    path_cutoff = now - timedelta(hours=_PATH_WINDOW_HOURS)
    path_rows = (await session.scalars(
        select(Alert)
        .where(
            Alert.file_path_hash == path_hash,
            Alert.received_at >= path_cutoff,
        )
        .order_by(desc(Alert.received_at))
        .limit(_MAX_PATH_ALERTS)
    )).all()

    ctx.same_path_alerts = [_row_to_dict(r) for r in path_rows]

    # ── hash history ──────────────────────────────────────────────────────
    ctx.hash_prior_count = await session.scalar(
        select(func.count(Alert.id)).where(Alert.file_hash == alert.file_hash)
    ) or 0
    ctx.hash_seen_before = ctx.hash_prior_count > 0

    # ── format for prompt injection ───────────────────────────────────────
    ctx.formatted = _format(ctx, alert)
    return ctx


# ── helpers ───────────────────────────────────────────────────────────────────

def _row_to_dict(row: Alert) -> dict[str, Any]:
    payload = row.normalized_payload or {}
    return {
        "file_path": payload.get("file_path", "(redacted)"),
        "entropy": payload.get("entropy"),
        "type_mismatch": payload.get("type_mismatch"),
        "pe_new_sections": bool(payload.get("pe_new_sections")),
        "modification_count": payload.get("modification_count"),
        "heuristic_verdict": row.heuristic_verdict,
        "metadata_score": row.metadata_score,
        "received_at": row.received_at.isoformat() if row.received_at else None,
    }


def _format(ctx: CorrelationContext, alert: StandardAlert) -> str:
    lines: list[str] = []

    lines.append(
        f"Hash seen before: {'yes' if ctx.hash_seen_before else 'no'}"
        + (f" ({ctx.hash_prior_count} prior alerts)" if ctx.hash_seen_before else "")
    )
    lines.append(
        f"Writer '{alert.writer_process}' total alerts last 30d: "
        f"{ctx.same_writer_count_30d}"
    )

    if ctx.same_writer_alerts:
        lines.append(
            f"\nSame writer last {_PROCESS_WINDOW_MINUTES}min "
            f"({len(ctx.same_writer_alerts)} alert(s)):"
        )
        for i, a in enumerate(ctx.same_writer_alerts, 1):
            flags = []
            if a.get("type_mismatch"):
                flags.append("type_mismatch")
            if a.get("pe_new_sections"):
                flags.append("new_PE_section")
            if (a.get("entropy") or 0) > 7.0:
                flags.append(f"entropy={a['entropy']:.1f}")
            if a.get("modification_count") == 0:
                flags.append("new_file")
            flag_str = f"  [{', '.join(flags)}]" if flags else ""
            lines.append(
                f"  {i}. {a['file_path']}"
                f"  verdict={a.get('heuristic_verdict','?')}"
                f"  score={a.get('metadata_score') or 0:.2f}"
                f"{flag_str}"
            )
    else:
        lines.append(
            f"No other alerts from '{alert.writer_process}' "
            f"in the last {_PROCESS_WINDOW_MINUTES} minutes."
        )

    if ctx.same_path_alerts:
        lines.append(
            f"\nSame file path last {_PATH_WINDOW_HOURS}h "
            f"({len(ctx.same_path_alerts)} alert(s)):"
        )
        for i, a in enumerate(ctx.same_path_alerts, 1):
            lines.append(
                f"  {i}. score={a.get('metadata_score') or 0:.2f}"
                f"  verdict={a.get('heuristic_verdict','?')}"
                f"  at {a.get('received_at','?')[:16]}"
            )

    return "\n".join(lines)

