"""
Decision agent — single LLM call with chain-of-thought and structured output.

Receives the fully enriched + correlated alert context and produces a
structured JSON verdict. Uses OpenAI's response_format=json_object to
guarantee parseable output; retries up to MAX_RETRIES on schema failures.

Model routing (via gateway/router.py):
  metadata_score > 0.9  → settings.default_decision_model   (gpt-4o)
  metadata_score 0.8-0.9 → settings.default_cheap_model     (gpt-4o-mini)
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Literal

if TYPE_CHECKING:
    from redis.asyncio import Redis

from aegis.agents.correlation_agent import CorrelationContext
from aegis.connectors.base import StandardAlert
from aegis.config.settings import settings
from aegis.heuristics.file_rules import HeuristicVerdict

log = logging.getLogger(__name__)

MAX_RETRIES = 2

SeverityLevel = Literal["low", "medium", "high", "critical"]
RecommendedAction = Literal["close", "monitor", "isolate", "escalate_to_human"]

_SYSTEM_PROMPT = """\
You are a security triage analyst reviewing file change events on monitored systems.
You receive structured metadata — no file contents, no network traffic.
Reason carefully and do not guess. If data is absent, say so.
Output ONLY valid JSON matching this exact schema:

{
  "verdict": "low" | "medium" | "high" | "critical",
  "confidence": <float 0.0-1.0>,
  "reasoning": "<step-by-step analysis, 2-5 sentences>",
  "explanation": "<one sentence for analyst dashboard>",
  "recommended_action": "close" | "monitor" | "isolate" | "escalate_to_human",
  "iocs": {
    "hashes": [...],
    "domains": [...],
    "urls": [],
    "ips": []
  }
}

Verdict guide:
  critical — confirmed malware family match or >30% VT engines
  high     — strong structural indicators (type mismatch + injection APIs + high entropy)
  medium   — suspicious but ambiguous (single indicator, unknown hash)
  low      — benign explanation exists, close with monitoring
"""


@dataclass
class DecisionVerdict:
    severity: SeverityLevel
    confidence: float
    explanation: str
    reasoning: str
    recommended_action: RecommendedAction = "monitor"
    iocs: dict[str, list[str]] = field(default_factory=lambda: {
        "hashes": [], "domains": [], "urls": [], "ips": []
    })


async def decide(
    alert: StandardAlert,
    heuristic: HeuristicVerdict,
    metadata_score: float,
    enrichment: dict[str, Any],
    correlation: CorrelationContext,
    redis: "Redis | None" = None,
) -> dict[str, Any]:
    """
    Call the LLM with full context. Returns a verdict dict matching the
    processor._build_verdict() shape so it drops in cleanly.

    Retries up to MAX_RETRIES on JSON parse or schema failures.
    Returns a fallback escalation verdict if all retries fail.
    """
    model = _pick_model(metadata_score)
    prompt = _build_prompt(alert, heuristic, metadata_score, enrichment, correlation)

    last_error: str = ""
    for attempt in range(MAX_RETRIES + 1):
        try:
            raw = await _call_llm(model, prompt, redis=redis)
            verdict = _parse_verdict(raw, alert)
            log.info(
                "decision_agent.verdict",
                alert_id=alert.alert_id,
                model=model,
                severity=verdict["result"],
                confidence=verdict["confidence"],
                attempt=attempt,
            )
            return verdict
        except Exception as exc:
            last_error = str(exc)
            log.warning(
                "decision_agent.retry",
                alert_id=alert.alert_id,
                attempt=attempt,
                error=last_error,
            )

    log.error(
        "decision_agent.all_retries_failed",
        alert_id=alert.alert_id,
        error=last_error,
    )
    return _fallback(alert)


# ── LLM call ──────────────────────────────────────────────────────────────────

async def _call_llm(model: str, prompt: str, redis: "Redis | None" = None) -> str:
    """Call OpenAI chat completions with JSON mode. Returns raw response string."""
    from openai import AsyncOpenAI

    # Enforce rate limit before every LLM call
    if redis is not None:
        from aegis.gateway.rate_limiter import RateLimiter
        limiter = RateLimiter.for_openai(redis)
        await limiter.acquire()  # blocks if at 50 calls/min; raises TimeoutError after 2 min

    client = AsyncOpenAI(api_key=settings.openai_api_key)
    response = await client.chat.completions.create(
        model=model,
        response_format={"type": "json_object"},
        messages=[
            {"role": "system", "content": _SYSTEM_PROMPT},
            {"role": "user",   "content": prompt},
        ],
        temperature=0.1,   # low temperature for consistent structured output
        max_tokens=800,
        timeout=30,
    )
    return response.choices[0].message.content or ""


# ── prompt builder ────────────────────────────────────────────────────────────

def _build_prompt(
    alert: StandardAlert,
    heuristic: HeuristicVerdict,
    score: float,
    enrichment: dict[str, Any],
    correlation: CorrelationContext,
) -> str:
    from aegis.redaction.redactor import redact_string

    # Redact absolute path — keep filename + parent dir only, then redact usernames
    import os
    safe_path = os.path.join(
        os.path.basename(os.path.dirname(alert.file_path)),
        os.path.basename(alert.file_path),
    )
    safe_path, _ = redact_string(safe_path)

    # Hash reputation block
    if enrichment.get("hash_malicious"):
        hash_rep = enrichment.get("hash_verdict_reason", "confirmed malicious")
    elif enrichment.get("vt_malicious") is not None:
        hash_rep = (
            f"VirusTotal: {enrichment['vt_malicious']}/{enrichment.get('vt_total', '?')} engines"
            f"  reputation={enrichment.get('vt_reputation', 'n/a')}"
        )
    else:
        hash_rep = "Not found in MalwareBazaar or VirusTotal (unknown hash)"

    # Domain age block
    domain_ages = enrichment.get("domain_ages", {})
    domain_block = ""
    if alert.extracted_domains:
        domain_lines = []
        for d in alert.extracted_domains[:5]:
            age = domain_ages.get(d)
            age_str = f"{age}d old" if age is not None else "age unknown"
            uh_hit = d in (enrichment.get("urlhaus_hits") or [])
            domain_lines.append(f"  {d}  ({age_str}{'  ← URLhaus hit' if uh_hit else ''})")
        domain_block = "Extracted domains:\n" + "\n".join(domain_lines)
    else:
        domain_block = "Extracted domains: none"

    # Injection APIs
    inj_str = ", ".join(alert.pe_imports[:6]) if alert.pe_imports else "none"
    sections_str = (
        ", ".join(s.get("name", "?") for s in alert.pe_new_sections[:4])
        if alert.pe_new_sections else "none"
    )

    return f"""FILE EVENT:
- Path (redacted): .../{safe_path}
- SHA-256: {alert.file_hash}
- Writer: {alert.writer_process or 'unknown'}  (parent: {alert.writer_parent or 'unknown'})
- Lineage: {' → '.join(alert.writer_parent_chain[:5]) if alert.writer_parent_chain else 'unavailable'}
- Times modified: {alert.modification_count}

STRUCTURAL METADATA:
- Entropy: {alert.entropy:.2f}  (>7.2 suggests packing/encryption)
- Magic type: {alert.file_type_magic},  extension: .{alert.file_extension}
- Type mismatch: {alert.type_mismatch}
- PE injection APIs: {inj_str}
- New PE sections: {sections_str}
{domain_block}

HEURISTIC LAYER:
- Result: {heuristic.result}  confidence: {heuristic.confidence:.2f}
- Reason: {heuristic.reason}
- Metadata score: {score:.3f}  (escalation threshold: {settings.escalate_to_agent_threshold})

REPUTATION:
- {hash_rep}

CORRELATION HISTORY:
{correlation.formatted}"""


# ── helpers ───────────────────────────────────────────────────────────────────

def _pick_model(score: float) -> str:
    if score > 0.9:
        return settings.default_decision_model   # gpt-4o
    return settings.default_cheap_model          # gpt-4o-mini


def _parse_verdict(raw: str, alert: StandardAlert) -> dict[str, Any]:
    """Parse the LLM JSON response and map to processor verdict shape."""
    data = json.loads(raw)

    severity = data.get("verdict", "medium")
    confidence = float(data.get("confidence", 0.5))
    reasoning = data.get("reasoning", "")
    explanation = data.get("explanation", reasoning[:120])
    action = data.get("recommended_action", "monitor")
    iocs = data.get("iocs", {})

    # Map LLM severity to processor result labels
    result = "suspicious"
    if severity == "critical":
        result = "malicious"
    elif severity == "low":
        result = "benign"

    return {
        "alert_id": alert.alert_id,
        "result": result,
        "confidence": round(confidence, 4),
        "score": round(confidence, 4),
        "reason": explanation,
        "factors": [f"llm_verdict:{severity}", f"action:{action}"],
        "enrichment": {
            "llm_reasoning": reasoning,
            "recommended_action": action,
            "iocs": iocs,
            "model_used": _pick_model(0.0),  # logged for audit
        },
    }


def _fallback(alert: StandardAlert) -> dict[str, Any]:
    return {
        "alert_id": alert.alert_id,
        "result": "suspicious",
        "confidence": 0.5,
        "score": 0.5,
        "reason": "LLM decision agent failed — escalating to human review",
        "factors": ["agent_failure_fallback"],
        "enrichment": {"recommended_action": "escalate_to_human"},
    }

