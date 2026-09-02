"""
Alert API routes.

Provides REST endpoints for alert management.
"""

import logging
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc

from app.database import get_db
from app.schemas.alerts import (
    AlertCreate,
    AlertResponse,
    AlertEvent,
    AlertAnalyzeRequest,
    AlertForwardRequest,
    SeverityLevel,
)
from app.models.alert import AlertRecord, NotificationLog, ChannelConfig
from app.channels import create_channel_from_config
from app.services.alert_router import alert_router


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/alerts", tags=["alerts"])


def _to_response(record: AlertRecord) -> AlertResponse:
    """
    Build an AlertResponse from an AlertRecord.
    """
    return AlertResponse(
        id=record.id,
        title=record.title,
        message=record.message,
        severity=record.severity,
        source=record.source,
        source_ip=record.source_ip,
        user=record.user,
        metadata=record.alert_metadata,
        status=record.status,
        analyst=record.analyst,
        analyst_notes=record.analyst_notes,
        analyzed_at=record.analyzed_at,
        forwarded_to_augur=record.forwarded_to_augur,
        augur_forwarded_at=record.augur_forwarded_at,
        created_at=record.created_at,
    )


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
        status=record.status,
        analyst=record.analyst,
        analyst_notes=record.analyst_notes,
        analyzed_at=record.analyzed_at,
        forwarded_to_augur=record.forwarded_to_augur,
        augur_forwarded_at=record.augur_forwarded_at,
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

    return [_to_response(r) for r in records]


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

    return _to_response(record)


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


@router.patch("/{alert_id}/analyze", response_model=AlertResponse)
async def analyze_alert(
    alert_id: int,
    body: AlertAnalyzeRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Mark an alert as reviewed by an analyst.

    Transitions the alert to an analyst-owned state with notes recorded,
    so it can be triaged and optionally forwarded to the Augur tier-2 hub.
    """
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    record.status = body.status
    record.analyst = body.analyst
    record.analyst_notes = body.notes or record.analyst_notes
    record.analyzed_at = datetime.now(timezone.utc)

    await db.commit()
    await db.refresh(record)
    return _to_response(record)


@router.post("/{alert_id}/forward-augur", response_model=AlertResponse)
async def forward_to_augur(
    alert_id: int,
    body: AlertForwardRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Forward an analyzed alert to the Augur tier-2 hub.

    Reuses the configured 'augur' webhook channel (a WebhookChannel stored in
    the channel configuration table) so the target URL and auth are identical
    to the normal severity-routed delivery.

    Raises:
        HTTPException 404: Alert not found / no augur channel configured
        HTTPException 502: Augur endpoint rejected the payload
    """
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    # Look up the configured 'augur' webhook channel
    config_result = await db.execute(
        select(ChannelConfig).where(ChannelConfig.name == "augur")
    )
    config = config_result.scalar_one_or_none()

    if not config:
        raise HTTPException(
            status_code=404,
            detail="No 'augur' channel configured",
        )

    channel = create_channel_from_config(
        config.channel_type,
        {
            "config": config.config,
            "enabled": True,
            "severity_min": config.severity_min,
        },
    )

    if not channel:
        raise HTTPException(
            status_code=502,
            detail="Configured 'augur' channel could not be instantiated",
        )

    event = AlertEvent(
        title=record.title,
        message=record.message,
        severity=record.severity,
        source=record.source,
        source_ip=record.source_ip,
        user=record.user,
        metadata={**(record.alert_metadata or {}), "notes": body.notes or ""},
        alert_id=f"alert-{record.id}",
    )
    if body.analyst:
        event.metadata["analyst"] = body.analyst

    try:
        success = await channel.send_async(event)
    except Exception as e:  # pragma: no cover - defensive
        logger.error(f"Error forwarding alert {record.id} to Augur: {e}")
        success = False

    if not success:
        raise HTTPException(
            status_code=502,
            detail="Failed to forward alert to Augur",
        )

    record.forwarded_to_augur = True
    record.augur_forwarded_at = datetime.now(timezone.utc)
    if body.analyst:
        record.analyst = body.analyst or record.analyst
    if body.notes:
        record.analyst_notes = body.notes

    await db.commit()
    await db.refresh(record)
    return _to_response(record)
