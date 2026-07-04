"""
Circuit breaker for LLM provider calls.

Tracks consecutive failures per provider. When the failure threshold is
exceeded the circuit opens and calls fail fast with a fallback response
until the recovery timeout elapses and a probe call is allowed through.

States: CLOSED (normal) → OPEN (failing fast) → HALF_OPEN (probing)
"""

from __future__ import annotations

from enum import Enum
from typing import Any, Callable, Coroutine


class CircuitState(Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """Circuit breaker for a single provider endpoint."""

    def __init__(
        self,
        name: str,
        failure_threshold: int = 5,
        recovery_timeout: float = 60.0,
    ) -> None:
        raise NotImplementedError

    async def call(
        self,
        fn: Callable[..., Coroutine[Any, Any, Any]],
        *args: Any,
        **kwargs: Any,
    ) -> Any:
        """
        Execute fn(*args, **kwargs) through the circuit breaker.
        Raises CircuitOpenError immediately when the circuit is OPEN.
        """
        raise NotImplementedError

    @property
    def state(self) -> CircuitState:
        raise NotImplementedError


class CircuitOpenError(Exception):
    """Raised when a call is rejected because the circuit is open."""
