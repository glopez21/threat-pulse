"""
Notification log API routes.

Provides REST endpoints for viewing notification history.
"""

import logging
from typing import List, Optional
from datetime import datetime, timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc, func

from app.database import get_db
from app.schemas.alerts import NotificationLogResponse, NotificationStatus, ChannelType
from app.models.alert import NotificationLog


logger = logging.getLogger(__name__)

router = APIRouter(prefix="/notifications", tags=["notifications"])


@router.get("/", response_model=List[NotificationLogResponse])
async def list_notifications(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=100),
    alert_id: Optional[str] = None,
    channel_type: Optional[str] = None,
    status: Optional[str] = None,
    since: Optional[datetime] = None,
    db: AsyncSession = Depends(get_db),
):
    """
    List notification logs with optional filtering.

    Args:
        skip: Number of records to skip (pagination)
        limit: Maximum number of records to return
        alert_id: Filter by alert ID
        channel_type: Filter by channel type
        status: Filter by status (sent, failed, rate_limited)
        since: Only show notifications since this time
        db: Database session

    Returns:
        List of notification logs
    """
    query = select(NotificationLog).order_by(desc(NotificationLog.sent_at))

    if alert_id:
        query = query.where(NotificationLog.alert_id == alert_id)

    if channel_type:
        query = query.where(NotificationLog.channel_type == channel_type)

    if status:
        query = query.where(NotificationLog.status == status)

    if since:
        query = query.where(NotificationLog.sent_at >= since)

    query = query.offset(skip).limit(limit)

    result = await db.execute(query)
    records = result.scalars().all()

    return [
        NotificationLogResponse(
            id=r.id,
            alert_id=r.alert_id,
            channel_type=r.channel_type,
            status=r.status,
            error_message=r.error_message,
            channel_config_id=r.channel_config_id,
            sent_at=r.sent_at,
        )
        for r in records
    ]


@router.get("/stats")
async def get_notification_stats(
    hours: int = Query(24, ge=1, le=168), db: AsyncSession = Depends(get_db)
):
    """
    Get notification statistics for the specified time period.

    Args:
        hours: Time period in hours (default 24)
        db: Database session

    Returns:
        Statistics including counts by channel and status
    """
    since = datetime.utcnow() - timedelta(hours=hours)

    # Total count
    total_result = await db.execute(
        select(func.count(NotificationLog.id)).where(NotificationLog.sent_at >= since)
    )
    total = total_result.scalar() or 0

    # Count by channel
    channel_result = await db.execute(
        select(NotificationLog.channel_type, func.count(NotificationLog.id).label("count"))
        .where(NotificationLog.sent_at >= since)
        .group_by(NotificationLog.channel_type)
    )
    by_channel = {row.channel_type: row.count for row in channel_result}

    # Count by status
    status_result = await db.execute(
        select(NotificationLog.status, func.count(NotificationLog.id).label("count"))
        .where(NotificationLog.sent_at >= since)
        .group_by(NotificationLog.status)
    )
    by_status = {row.status: row.count for row in status_result}

    # Success rate
    sent = by_status.get("sent", 0)
    success_rate = (sent / total * 100) if total > 0 else 0

    return {
        "period_hours": hours,
        "total_notifications": total,
        "sent": sent,
        "failed": by_status.get("failed", 0),
        "rate_limited": by_status.get("rate_limited", 0),
        "success_rate": round(success_rate, 2),
        "by_channel": by_channel,
        "by_status": by_status,
    }


@router.post("/{notification_id}/resend")
async def resend_notification(notification_id: int, db: AsyncSession = Depends(get_db)):
    """
    Attempt to resend a failed notification.

    Args:
        notification_id: Notification log ID
        db: Database session

    Returns:
        Result of resend attempt

    Raises:
        HTTPException: If notification not found or not failed
    """
    result = await db.execute(select(NotificationLog).where(NotificationLog.id == notification_id))
    record = result.scalar_one_or_none()

    if not record:
        from fastapi import HTTPException

        raise HTTPException(status_code=404, detail="Notification not found")

    if record.status == "sent":
        from fastapi import HTTPException

        raise HTTPException(
            status_code=400, detail="Cannot resend a notification that was already sent"
        )

    # Get channel from registry
    from app.channels import channel_registry

    channel = channel_registry.get_channel(record.channel_type)

    if not channel:
        from fastapi import HTTPException

        raise HTTPException(
            status_code=400, detail=f"Channel '{record.channel_type}' not available"
        )

    # Create test alert (we don't have the original alert data stored)
    from app.schemas.alerts import AlertEvent, SeverityLevel

    test_alert = AlertEvent(
        title=f"Resend: {record.alert_id}",
        message=f"Resend notification for alert {record.alert_id}",
        severity=SeverityLevel.INFO,
        source="Alerting Service",
    )

    # Send
    if hasattr(channel, "send_async"):
        success = await channel.send_async(test_alert)
    else:
        success = channel.send(test_alert)

    # Update record
    if success:
        record.status = "sent"
        record.error_message = None
        await db.commit()
        return {"status": "success", "message": "Notification resent successfully"}
    else:
        record.status = "failed"
        record.error_message = "Resend failed"
        await db.commit()
        return {"status": "failed", "message": "Resend attempt failed"}
