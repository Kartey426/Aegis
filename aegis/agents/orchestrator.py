"""
Agent orchestrator.

Since enrichment and heuristics are fully deterministic (handled in
pipeline/processor.py), the agent layer is lean:

  processor.py
    → heuristics          (deterministic, fast)
    → metadata_score      (deterministic, weighted)
    → enrichment          (MalwareBazaar, VT, URLhaus, WHOIS — deterministic)
    → run_agent_pipeline  ← this file, only for score >= escalate_threshold
        → correlation_agent.build_correlation_context()  (Postgres queries)
        → decision_agent.decide()                        (single LLM call)

Returns the DecisionVerdict dict from decision_agent, or a fallback verdict
if anything fails.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from redis.asyncio import Redis

from sqlalchemy.ext.asyncio import AsyncSession

from aegis.connectors.base import StandardAlert
from aegis.heuristics.file_rules import HeuristicVerdict

log = logging.getLogger(__name__)


async def run_agent_pipeline(
    alert: StandardAlert,
    heuristic: HeuristicVerdict,
    metadata_score: float,
    enrichment: dict[str, Any],
    session: AsyncSession,
    redis: "Redis | None" = None,
) -> dict[str, Any]:
    """
    Run correlation + decision agent for a single alert.
    Returns a verdict dict matching processor._build_verdict() shape.
    """
    from aegis.agents.correlation_agent import build_correlation_context
    from aegis.agents.decision_agent import decide

    try:
        correlation = await build_correlation_context(alert, session)
        verdict = await decide(
            alert=alert,
            heuristic=heuristic,
            metadata_score=metadata_score,
            enrichment=enrichment,
            correlation=correlation,
            redis=redis,
        )
        return verdict
    except Exception as exc:
        log.error(
            "orchestrator.pipeline_failed",
            alert_id=alert.alert_id,
            error=str(exc),
        )
        return _fallback_verdict(alert)


def _fallback_verdict(alert: StandardAlert) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "result": "suspicious",
        "confidence": 0.5,
        "score": 0.5,
        "reason": "agent pipeline failed — escalating to human review",
        "factors": ["agent_failure_fallback"],
        "enrichment": {"recommended_action": "escalate_to_human"},
    }
