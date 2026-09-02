import re
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from datetime import datetime, timedelta, timezone
from pydantic import BaseModel

import httpx

from app.core.database import get_db
from app.core.config import settings
from app.schemas.siem import (
    AlertResponse,
    AlertStats,
    AlertAnalyzeRequest,
    AlertForwardRequest,
)
from app.models.security import Alert
from app.services.security_service import AlertManager

router = APIRouter()


class SimilarAlertResponse(BaseModel):
    alert: AlertResponse
    similarity: float


_WORD_PATTERN = re.compile(r"\w+")


def _tokenize(text: str) -> set[str]:
    if not text:
        return set()
    return set(_WORD_PATTERN.findall(text.lower()))


def _jaccard_similarity(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    intersection = a & b
    union = a | b
    return len(intersection) / len(union) if union else 0.0


@router.get("", response_model=List[AlertResponse])
async def list_alerts(
    severity: Optional[str] = None,
    status: Optional[str] = None,
    source_ip: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    skip: int = 0,
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
):
    stmt = select(Alert)

    if severity:
        stmt = stmt.where(Alert.severity == severity)
    if status:
        stmt = stmt.where(Alert.status == status)
    if source_ip:
        stmt = stmt.where(Alert.source_ip == source_ip)
    if start_time:
        stmt = stmt.where(Alert.created_at >= start_time)
    if end_time:
        stmt = stmt.where(Alert.created_at <= end_time)

    stmt = stmt.order_by(Alert.created_at.desc()).offset(skip).limit(limit)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/stats", response_model=AlertStats)
async def get_alert_stats(
    hours: int = Query(default=24, ge=1, le=168), db: AsyncSession = Depends(get_db)
):
    start_time = datetime.now(timezone.utc) - timedelta(hours=hours)

    result = await db.execute(select(Alert).where(Alert.created_at >= start_time))
    alerts = result.scalars().all()

    by_severity = {}
    open_count = 0
    ack_count = 0
    resolved_count = 0

    for alert in alerts:
        by_severity[alert.severity] = by_severity.get(alert.severity, 0) + 1
        if alert.status == "open":
            open_count += 1
        elif alert.status == "acknowledged":
            ack_count += 1
        elif alert.status == "resolved":
            resolved_count += 1

    return AlertStats(
        total=len(alerts),
        open=open_count,
        acknowledged=ack_count,
        resolved=resolved_count,
        by_severity=by_severity,
    )


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )
    return alert


@router.get("/{alert_id}/similar", response_model=list[SimilarAlertResponse])
async def similar_alerts(
    alert_id: int,
    limit: int = Query(default=10, ge=1, le=50),
    days: int = Query(default=30, ge=1, le=365),
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(status_code=404, detail="Alert not found")

    target_tokens = _tokenize(target.title + " " + (target.description or ""))

    similar = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    all_alerts = await db.execute(
        select(Alert).where(
            Alert.id != alert_id,
            Alert.created_at >= cutoff,
        )
    )
    for candidate in all_alerts.scalars().all():
        candidate_tokens = _tokenize(
            candidate.title + " " + (candidate.description or "")
        )
        sim = _jaccard_similarity(target_tokens, candidate_tokens)
        if sim > 0.15:
            similar.append(
                SimilarAlertResponse(
                    alert=AlertResponse.model_validate(candidate), similarity=round(sim, 4)
                )
            )

    similar.sort(key=lambda x: x.similarity, reverse=True)
    return similar[:limit]


@router.patch("/{alert_id}/acknowledge", response_model=AlertResponse)
async def acknowledge_alert(
    alert_id: int, username: str = Query(...), db: AsyncSession = Depends(get_db)
):
    alert = await AlertManager.acknowledge_alert(db, alert_id, username)
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )
    return alert


@router.patch("/{alert_id}/resolve", response_model=AlertResponse)
async def resolve_alert(
    alert_id: int, action: str = Query(...), db: AsyncSession = Depends(get_db)
):
    alert = await AlertManager.resolve_alert(db, alert_id, action)
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )
    return alert


@router.patch("/{alert_id}/analyze", response_model=AlertResponse)
async def analyze_alert(
    alert_id: int,
    body: AlertAnalyzeRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Mark a SIEM alert as reviewed by an analyst.
    """
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )

    alert.status = body.status
    alert.analyst = body.analyst
    alert.analyst_notes = body.notes or alert.analyst_notes
    alert.analyzed_at = datetime.now(timezone.utc)

    await db.commit()
    await db.refresh(alert)
    return alert


@router.post("/{alert_id}/forward-augur", response_model=AlertResponse)
async def forward_alert_to_augur(
    alert_id: int,
    body: AlertForwardRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Forward a SIEM alert to the Augur tier-2 hub.
    """
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Alert not found"
        )

    if not settings.AUGUR_WEBHOOK_URL:
        raise HTTPException(
            status_code=404, detail="Augur webhook URL not configured"
        )

    payload = {
        "event_type": "threatpulse_siem_alert",
        "severity": alert.severity,
        "source": alert.title,
        "agent_id": "threatpulse-siem",
        "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f"),
        "title": alert.title[:512],
        "payload": {
            "description": alert.description,
            "action_taken": alert.action_taken,
            "notes": body.notes or "",
        },
        "context": {
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "alert_id": alert.id,
        },
        "tags": ["threatpulse", "siem", alert.severity],
    }
    if body.analyst:
        payload["payload"]["analyst"] = body.analyst

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(settings.AUGUR_WEBHOOK_URL, json=payload)
            if not 200 <= resp.status_code < 300:
                raise HTTPException(
                    status_code=502,
                    detail=f"Augur rejected payload: {resp.status_code} {resp.text[:200]}",
                )
    except httpx.HTTPError as e:
        raise HTTPException(
            status_code=502, detail=f"Failed to forward to Augur: {e}"
        )

    alert.forwarded_to_augur = True
    alert.augur_forwarded_at = datetime.now(timezone.utc)
    if body.analyst:
        alert.analyst = body.analyst or alert.analyst
    if body.notes:
        alert.analyst_notes = body.notes

    await db.commit()
    await db.refresh(alert)
    return alert
