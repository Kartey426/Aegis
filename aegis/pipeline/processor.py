"""
Main pipeline processor.

Orchestrates the full triage flow for a single StandardAlert:
  1. Redis cache check    — skip re-processing if hash seen recently
  2. Local threat_intel   — hash match against daily feed table
  3. Heuristic layer      — deterministic rules; may close immediately
  4. Metadata score       — weighted scoring
  5. Enrichment           — MalwareBazaar → VirusTotal, URLhaus, WHOIS
  6. Re-score             — fold enrichment signals into final score
  7. Persist to Postgres  — write Alert row; open Case if malicious/high
  8. Agent stub           — placeholder for Phase 2 LLM orchestration

Called by both the on-demand API endpoint and the incremental scheduler job.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import asdict
from datetime import datetime, timezone
from typing import Any

from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.classifier.metadata_scorer import ScorerResult, metadata_score
from aegis.config.settings import settings
from aegis.connectors.base import StandardAlert
from aegis.enrichment import malwarebazaar, virustotal, urlhaus, whois
from aegis.heuristics.file_rules import HeuristicVerdict, run_heuristics
from aegis.store.models import Alert, Case, ThreatIntel
from aegis.store.redis import (
    DOMAIN_REP_TTL,
    HASH_VERDICT_TTL,
    WHOIS_TTL,
    cache_get,
    cache_set,
)

log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

async def process_alert(
    alert: StandardAlert,
    session: AsyncSession,
    redis: Redis,
) -> dict[str, Any]:
    """
    Run a StandardAlert through the full pipeline.

    Returns a verdict dict:
      {
        "alert_id": str,
        "result": "malicious" | "suspicious" | "benign" | "unknown",
        "confidence": float,
        "score": float,
        "reason": str,
        "factors": list[str],
        "enrichment": dict,
      }
    """
    alert_id = str(uuid.uuid4())

    # ------------------------------------------------------------------
    # 1. Redis cache: skip if we've already scored this hash recently
    # ------------------------------------------------------------------
    cache_key = f"hash:{alert.file_hash}"
    cached = await cache_get(redis, cache_key)
    if cached is not None:
        log.debug("pipeline.cache_hit", hash=alert.file_hash)
        cached["alert_id"] = alert_id
        return cached

    # ------------------------------------------------------------------
    # 2. Local threat_intel table (populated by daily feed pull)
    # ------------------------------------------------------------------
    local_hit = await _check_local_feed(session, alert.file_hash)

    # ------------------------------------------------------------------
    # 3. Deterministic heuristics
    # ------------------------------------------------------------------
    heuristic: HeuristicVerdict = run_heuristics(
        alert,
        threat_intel_hashes=frozenset([alert.file_hash]) if local_hit else None,
    )

    # Immediate close: hash confirmed malicious by local feed
    if heuristic.result == "malicious":
        verdict = _build_verdict(
            alert_id, "malicious", 1.0, heuristic.reason, [], {}
        )
        await _persist(session, alert, alert_id, heuristic, verdict, score=1.0)
        await cache_set(redis, cache_key, verdict, HASH_VERDICT_TTL)
        return verdict

    # ------------------------------------------------------------------
    # 4. Metadata score (first pass, no enrichment yet)
    # ------------------------------------------------------------------
    scorer_result: ScorerResult = metadata_score(alert, heuristic)

    # Fast-close benign: low score AND no heuristic flags
    if (
        scorer_result.score <= settings.close_as_benign_threshold
        and heuristic.result == "unknown"
    ):
        verdict = _build_verdict(
            alert_id, "benign", scorer_result.score,
            "score below benign threshold with no heuristic flags",
            scorer_result.contributing_factors, {},
        )
        await _persist(session, alert, alert_id, heuristic, verdict,
                       score=scorer_result.score)
        # Short TTL for benign so it gets re-evaluated if the file changes
        await cache_set(redis, cache_key, verdict, 3600)
        return verdict

    # ------------------------------------------------------------------
    # 5. Enrichment (only when score is non-trivial)
    # ------------------------------------------------------------------
    enrichment: dict[str, Any] = {}

    if scorer_result.score > settings.close_as_benign_threshold:
        enrichment = await _enrich(alert, redis)

    # ------------------------------------------------------------------
    # 6. Re-score with domain age enrichment folded in
    # ------------------------------------------------------------------
    domain_ages = enrichment.get("domain_ages", {})
    final_scorer: ScorerResult = metadata_score(alert, heuristic,
                                                domain_ages=domain_ages or None)

    # Override result to malicious if enrichment confirmed it
    if enrichment.get("hash_malicious"):
        verdict = _build_verdict(
            alert_id, "malicious", 1.0,
            enrichment.get("hash_verdict_reason", "confirmed by threat intel"),
            final_scorer.contributing_factors, enrichment,
        )
        await _persist(session, alert, alert_id, heuristic, verdict, score=1.0)
        await cache_set(redis, cache_key, verdict, HASH_VERDICT_TTL)
        return verdict

    # Map numeric score to result label
    if final_scorer.score >= settings.escalate_to_agent_threshold:
        result_label = "suspicious"
    elif final_scorer.score <= settings.close_as_benign_threshold:
        result_label = "benign"
    else:
        result_label = heuristic.result if heuristic.result != "unknown" else "suspicious"

    reason = (
        heuristic.reason
        if heuristic.result != "unknown"
        else f"metadata score {final_scorer.score:.2f}"
    )

    verdict = _build_verdict(
        alert_id, result_label, final_scorer.score,
        reason, final_scorer.contributing_factors, enrichment,
    )

    # ------------------------------------------------------------------
    # 7. Persist
    # ------------------------------------------------------------------
    await _persist(session, alert, alert_id, heuristic, verdict,
                   score=final_scorer.score)
    await cache_set(redis, cache_key, verdict, HASH_VERDICT_TTL)

    # ------------------------------------------------------------------
    # 8. Agent escalation (score >= threshold and OpenAI key configured)
    # ------------------------------------------------------------------
    if result_label in ("malicious", "suspicious") and settings.openai_api_key:
        from aegis.agents.orchestrator import run_agent_pipeline
        agent_verdict = await run_agent_pipeline(
            alert=alert,
            heuristic=heuristic,
            metadata_score=final_scorer.score,
            enrichment=enrichment,
            session=session,
            redis=redis,
        )
        # Agent verdict takes precedence — it has seen the full context
        log.info(
            "pipeline.agent_verdict",
            alert_id=alert_id,
            result=agent_verdict.get("result"),
            confidence=agent_verdict.get("confidence"),
        )
        await cache_set(redis, cache_key, agent_verdict, HASH_VERDICT_TTL)
        return agent_verdict

    return verdict


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

async def _check_local_feed(session: AsyncSession, file_hash: str) -> bool:
    """Return True if the hash is in the local threat_intel table."""
    row = await session.scalar(
        select(ThreatIntel.id)
        .where(ThreatIntel.type == "hash", ThreatIntel.value == file_hash)
        .limit(1)
    )
    return row is not None


async def _enrich(alert: StandardAlert, redis: Redis) -> dict[str, Any]:
    """
    Run external enrichment for the alert's hash and extracted domains.
    Returns a dict with all enrichment results; missing keys mean not found.
    """
    result: dict[str, Any] = {}

    # --- Hash lookup: MalwareBazaar first, VirusTotal fallback ---
    mb_result = await malwarebazaar.lookup_hash(alert.file_hash)
    if mb_result.found:
        result["hash_malicious"] = True
        result["hash_verdict_reason"] = (
            f"MalwareBazaar: {mb_result.malware_family or 'unknown family'}"
        )
        result["malware_family"] = mb_result.malware_family
        result["hash_tags"] = mb_result.tags
    else:
        vt_result = await virustotal.lookup_hash(alert.file_hash)
        if vt_result.found:
            result["vt_malicious"] = vt_result.malicious_count
            result["vt_total"] = vt_result.total_engines
            result["vt_reputation"] = vt_result.reputation
            result["vt_name"] = vt_result.meaningful_name
            # Consider malicious if >10% of engines flag it
            if vt_result.total_engines > 0:
                ratio = vt_result.malicious_count / vt_result.total_engines
                result["hash_malicious"] = ratio >= 0.10
                if result["hash_malicious"]:
                    result["hash_verdict_reason"] = (
                        f"VirusTotal: {vt_result.malicious_count}/"
                        f"{vt_result.total_engines} engines"
                    )

    # --- Domain lookups ---
    domain_ages: dict[str, int | None] = {}
    domain_threats: list[str] = []

    for domain in alert.extracted_domains[:10]:  # cap at 10 to limit API calls
        # URLhaus check (cached via Redis)
        uh_key = f"domain:{domain}"
        cached_uh = await cache_get(redis, uh_key)
        if cached_uh is not None:
            uh_found = cached_uh.get("found", False)
        else:
            uh = await urlhaus.lookup_domain(domain)
            uh_found = uh.found
            await cache_set(redis, uh_key, {"found": uh.found, "threat": uh.threat},
                            DOMAIN_REP_TTL)

        if uh_found:
            domain_threats.append(domain)

        # WHOIS age check (cached via Redis)
        w_key = f"whois:{domain}"
        cached_w = await cache_get(redis, w_key)
        if cached_w is not None:
            domain_ages[domain] = cached_w.get("age_days")
        else:
            w = await whois.lookup_domain_age(domain)
            domain_ages[domain] = w.age_days
            await cache_set(redis, w_key, {"age_days": w.age_days}, WHOIS_TTL)

    if domain_ages:
        result["domain_ages"] = domain_ages
    if domain_threats:
        result["urlhaus_hits"] = domain_threats

    return result


async def _persist(
    session: AsyncSession,
    alert: StandardAlert,
    alert_id: str,
    heuristic: HeuristicVerdict,
    verdict: dict[str, Any],
    score: float,
) -> None:
    """Write Alert row and (if malicious/suspicious) a Case row."""
    now = datetime.now(tz=timezone.utc)

    import hashlib
    path_hash = hashlib.sha256(alert.file_path.encode()).hexdigest()

    alert_row = Alert(
        id=uuid.UUID(alert_id),
        source_type=alert.source_type,
        file_path_hash=path_hash,
        file_hash=alert.file_hash,
        writer_process=alert.writer_process or None,
        writer_parent=alert.writer_parent or None,
        writer_lineage=alert.writer_parent_chain or [],
        normalized_payload=_alert_to_dict(alert),
        received_at=now,
        status="open" if verdict["result"] != "benign" else "closed",
        heuristic_verdict=heuristic.result,
        metadata_score=score,
        classifier_confidence=verdict.get("confidence"),
    )
    session.add(alert_row)

    if verdict["result"] in ("malicious", "suspicious"):
        case_row = Case(
            id=uuid.uuid4(),
            alert_id=uuid.UUID(alert_id),
            severity=verdict["result"],
            severity_score=score,
            confidence=verdict.get("confidence", score),
            explanation=verdict.get("reason", ""),
            reasoning=json.dumps(verdict.get("factors", [])),
            structured_iocs=verdict.get("enrichment") or {},
            decided_by="metadata_score",
            reviewed_by_human=False,
            created_at=now,
        )
        session.add(case_row)

    await session.commit()


def _build_verdict(
    alert_id: str,
    result: str,
    confidence: float,
    reason: str,
    factors: list[str],
    enrichment: dict[str, Any],
) -> dict[str, Any]:
    return {
        "alert_id": alert_id,
        "result": result,
        "confidence": round(confidence, 4),
        "score": round(confidence, 4),
        "reason": reason,
        "factors": factors,
        "enrichment": enrichment,
    }


def _alert_to_dict(alert: StandardAlert) -> dict[str, Any]:
    """Serialize StandardAlert to a JSON-safe dict for storage in JSONB."""
    return {
        "file_path": alert.file_path,
        "file_hash": alert.file_hash,
        "entropy": alert.entropy,
        "file_type_magic": alert.file_type_magic,
        "file_extension": alert.file_extension,
        "type_mismatch": alert.type_mismatch,
        "pe_imports": alert.pe_imports,
        "pe_new_sections": alert.pe_new_sections,
        "extracted_domains": alert.extracted_domains,
        "writer_process": alert.writer_process,
        "writer_pid": alert.writer_pid,
        "writer_parent": alert.writer_parent,
        "writer_parent_chain": alert.writer_parent_chain,
        "size_delta_bytes": alert.size_delta_bytes,
        "modification_count": alert.modification_count,
        "first_seen": alert.first_seen.isoformat() if alert.first_seen else None,
    }

