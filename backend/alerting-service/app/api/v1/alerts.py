"""
Alert API routes.

Provides REST endpoints for alert management.
"""

import logging
from typing import List, Optional
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from app.database import get_db
from app.schemas.alerts import (
    AlertCreate,
    AlertResponse,
    AlertEvent,
    SeverityLevel,
    NotificationStatus,
)
from app.models.alert import AlertRecord, NotificationLog
from app.services.alert_router import alert_router
from app.channels import channel_registry, create_channel_from_config


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/alerts", tags=["alerts"])


@router.post("/", response_model=AlertResponse, status_code=201)
async def create_alert(
    alert: AlertCreate, background_tasks: BackgroundTasks, db: AsyncSession = Depends(get_db)
):
    """
    Create and send a new alert.

    The alert will be routed to configured channels based on severity
    and stored in the database for auditing.

    Args:
        alert: Alert data
        background_tasks: FastAPI background tasks
        db: Database session

    Returns:
        Created alert record
    """
    # Convert to AlertEvent
    alert_event = AlertEvent(
        title=alert.title,
        message=alert.message,
        severity=alert.severity,
        source=alert.source,
        source_ip=alert.source_ip,
        user=alert.user,
        metadata=alert.metadata,
        incident_id=alert.incident_id,
    )

    # Get channel names to use
    explicit_channels = None
    if alert.channels:
        explicit_channels = [c.value for c in alert.channels]

    # Store alert record
    record = AlertRecord(
        title=alert.title,
        message=alert.message,
        severity=alert.severity.value,
        source=alert.source,
        source_ip=alert.source_ip,
        user=alert.user,
        metadata=alert.metadata,
        incident_id=alert.incident_id,
    )

    db.add(record)
    await db.commit()
    await db.refresh(record)

    # Set alert_id for logging
    alert_event.alert_id = f"alert-{record.id}"

    # Send alert in background
    background_tasks.add_task(alert_router.route_alert, alert_event, explicit_channels)

    return AlertResponse(
        id=record.id,
        title=record.title,
        message=record.message,
        severity=record.severity,
        source=record.source,
        source_ip=record.source_ip,
        user=record.user,
        metadata=record.alert_metadata,
        created_at=record.created_at,
    )


@router.get("/", response_model=List[AlertResponse])
async def list_alerts(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    severity: Optional[SeverityLevel] = None,
    source: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
):
    """
    List alerts with optional filtering.

    Args:
        skip: Number of records to skip (pagination)
        limit: Maximum number of records to return
        severity: Filter by severity level
        source: Filter by source
        db: Database session

    Returns:
        List of alerts
    """
    query = select(AlertRecord).order_by(desc(AlertRecord.created_at))

    if severity:
        query = query.where(AlertRecord.severity == severity.value)
    if source:
        query = query.where(AlertRecord.source == source)

    query = query.offset(skip).limit(limit)

    result = await db.execute(query)
    records = result.scalars().all()

    return [
        AlertResponse(
            id=r.id,
            title=r.title,
            message=r.message,
            severity=r.severity,
            source=r.source,
            source_ip=r.source_ip,
            user=r.user,
            metadata=r.metadata,
            created_at=r.created_at,
        )
        for r in records
    ]


@router.get("/{alert_id}", response_model=AlertResponse)
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    """
    Get a specific alert by ID.

    Args:
        alert_id: Alert ID
        db: Database session

    Returns:
        Alert details

    Raises:
        HTTPException: If alert not found
    """
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    return AlertResponse(
        id=record.id,
        title=record.title,
        message=record.message,
        severity=record.severity,
        source=record.source,
        source_ip=record.source_ip,
        user=record.user,
        metadata=record.alert_metadata,
        created_at=record.created_at,
    )


@router.get("/{alert_id}/notifications")
async def get_alert_notifications(alert_id: int, db: AsyncSession = Depends(get_db)):
    """
    Get all notifications for a specific alert.

    Args:
        alert_id: Alert ID
        db: Database session

    Returns:
        List of notification logs
    """
    result = await db.execute(
        select(NotificationLog)
        .where(NotificationLog.alert_id.like(f"%{alert_id}%"))
        .order_by(desc(NotificationLog.sent_at))
    )
    logs = result.scalars().all()

    return [
        {
            "id": log.id,
            "channel_type": log.channel_type,
            "status": log.status,
            "error_message": log.error_message,
            "sent_at": log.sent_at,
        }
        for log in logs
    ]
