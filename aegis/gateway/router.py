"""
Cost-aware model router.

Routes LLM calls to cheaper models (e.g. gpt-4o-mini) for low-complexity
steps (Enrichment Agent tool selection) and to stronger models (e.g. gpt-4o)
only for the Decision Agent's final synthesis.
"""

from __future__ import annotations

from typing import Any


def get_model_for_task(task: str) -> str:
    """
    Return the appropriate model name for the given task identifier.

    Tasks:
      'decision'    → strong model (default_decision_model from settings)
      'correlation' → cheap model  (default_cheap_model from settings)
      'enrichment'  → no LLM (deterministic); raises ValueError
    """
    raise NotImplementedError


async def call_llm(
    model: str,
    messages: list[dict[str, str]],
    response_format: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Send a chat completion request through the gateway.
    Applies rate limiting and circuit-breaker logic before the call.
    """
    raise NotImplementedError
