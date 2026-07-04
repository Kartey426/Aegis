"""
GET /cases — review queue for analyst triage.

Returns paginated cases ordered by severity score descending,
with optional filters for severity level and review status.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, HTTPException, Query, Request
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from aegis.store.models import Case
from aegis.store.postgres import engine

router = APIRouter(prefix="/cases", tags=["cases"])


def _case_to_dict(c: Case) -> dict:
    return {
        "id": str(c.id),
        "alert_id": str(c.alert_id),
        "severity": c.severity,
        "severity_score": c.severity_score,
        "confidence": c.confidence,
        "explanation": c.explanation,
        "recommended_action": c.recommended_action,
        "decided_by": c.decided_by,
        "reviewed_by_human": c.reviewed_by_human,
        "created_at": c.created_at.isoformat() if c.created_at else None,
        "structured_iocs": c.structured_iocs or {},
    }


@router.get("/", response_model=list[dict])
async def list_cases(
    severity: str | None = Query(default=None, description="Filter by severity: malicious|suspicious"),
    reviewed: bool | None = Query(default=None, description="Filter by human review status"),
    limit: int = Query(default=50, le=200),
    offset: int = Query(default=0, ge=0),
) -> list[dict]:
    """Return paginated cases ordered by severity_score DESC."""
    async with AsyncSession(engine) as session:
        stmt = select(Case).order_by(Case.severity_score.desc())

        if severity is not None:
            stmt = stmt.where(Case.severity == severity)
        if reviewed is not None:
            stmt = stmt.where(Case.reviewed_by_human == reviewed)

        stmt = stmt.limit(limit).offset(offset)
        rows = (await session.scalars(stmt)).all()

    return [_case_to_dict(c) for c in rows]


@router.get("/{case_id}", response_model=dict)
async def get_case(case_id: str) -> dict:
    """Return a single case by ID, including full IOC and reasoning fields."""
    try:
        cid = uuid.UUID(case_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID format")

    async with AsyncSession(engine) as session:
        case = await session.get(Case, cid)

    if case is None:
        raise HTTPException(status_code=404, detail="Case not found")

    result = _case_to_dict(case)
    result["reasoning"] = case.reasoning  # include chain-of-thought on single-case fetch
    return result


@router.patch("/{case_id}/review", response_model=dict)
async def mark_reviewed(case_id: str) -> dict:
    """Mark a case as reviewed by a human analyst."""
    try:
        cid = uuid.UUID(case_id)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid case ID format")

    async with AsyncSession(engine) as session:
        case = await session.get(Case, cid)
        if case is None:
            raise HTTPException(status_code=404, detail="Case not found")

        case.reviewed_by_human = True
        await session.commit()
        await session.refresh(case)

    return _case_to_dict(case)

