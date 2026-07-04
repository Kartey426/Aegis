"""
POST /alerts — on-demand alert submission and triage.

Accepts a file-scan alert payload, runs it through the full pipeline,
and returns the resulting case verdict synchronously.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from pathlib import Path

from fastapi import APIRouter, Request
from pydantic import BaseModel

router = APIRouter(prefix="/alerts", tags=["alerts"])


class AlertSubmission(BaseModel):
    """Request body for POST /alerts."""
    file_path: str
    file_hash: str
    writer_process: str | None = None
    writer_pid: int | None = None


class AlertResponse(BaseModel):
    """Response body for POST /alerts."""
    alert_id: str
    result: str
    confidence: float
    score: float
    reason: str
    factors: list[str]


@router.post("/", response_model=AlertResponse, status_code=201)
async def submit_alert(body: AlertSubmission, request: Request) -> AlertResponse:
    """
    Submit an alert for on-demand triage.
    Normalizes the payload, runs the pipeline, and returns the verdict.
    """
    from aegis.connectors.base import StandardAlert
    from aegis.pipeline.processor import process_alert
    from aegis.store.postgres import engine
    from sqlalchemy.ext.asyncio import AsyncSession

    now = datetime.utcnow()
    alert = StandardAlert(
        source_type="file_scan",
        alert_id=str(uuid.uuid4()),
        received_at=now,
        file_path=body.file_path,
        file_hash=body.file_hash,
        hash_changed_from="",
        writer_process=body.writer_process or "unknown",
        writer_pid=body.writer_pid or 0,
        writer_parent="unknown",
        writer_parent_chain=[],
        entropy=0.0,
        file_type_magic="unknown",
        file_extension=Path(body.file_path).suffix.lstrip("."),
        type_mismatch=False,
        pe_imports=[],
        pe_new_sections=[],
        extracted_domains=[],
        size_delta_bytes=0,
        baseline_path="",
        first_seen=now,
        modification_count=1,
    )

    redis = request.app.state.redis
    async with AsyncSession(engine) as session:
        verdict = await process_alert(alert, session, redis)

    return AlertResponse(
        alert_id=verdict["alert_id"],
        result=verdict["result"],
        confidence=verdict["confidence"],
        score=verdict["score"],
        reason=verdict["reason"],
        factors=verdict["factors"],
    )
