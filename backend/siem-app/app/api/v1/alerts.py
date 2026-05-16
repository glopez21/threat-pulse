from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from datetime import datetime, timedelta

from app.core.database import get_db
from app.schemas.siem import AlertResponse, AlertStats
from app.models.security import Alert
from app.services.security_service import AlertManager

router = APIRouter()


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
    start_time = datetime.utcnow() - timedelta(hours=hours)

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
