from fastapi import APIRouter, Depends
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession
from datetime import datetime, timedelta, timezone

from app.core.database import get_db
from app.schemas.siem import DashboardSummary
from app.models.security import LogEntry, Alert, ThreatIntelligence

router = APIRouter()


@router.get("/summary", response_model=DashboardSummary)
async def get_dashboard_summary(db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    last_24h = now - timedelta(hours=24)

    logs_24h_result = await db.execute(
        select(func.count()).select_from(LogEntry).where(LogEntry.timestamp >= last_24h)
    )
    logs_24h = logs_24h_result.scalar()

    alerts_24h_result = await db.execute(
        select(func.count()).select_from(Alert).where(Alert.created_at >= last_24h)
    )
    alerts_24h = alerts_24h_result.scalar()

    critical_alerts_result = await db.execute(
        select(func.count()).select_from(Alert).where(
            Alert.severity == "critical", Alert.status == "open"
        )
    )
    critical_alerts = critical_alerts_result.scalar()

    logs_result = await db.execute(
        select(LogEntry).where(LogEntry.timestamp >= last_24h)
    )
    logs = logs_result.scalars().all()

    source_counts = {}
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    for log in logs:
        source_counts[log.source] = source_counts.get(log.source, 0) + 1

    alerts_result = await db.execute(
        select(Alert).where(Alert.created_at >= last_24h)
    )
    alerts = alerts_result.scalars().all()
    for alert in alerts:
        sev = alert.severity.lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

    top_sources = [
        {"source": k, "count": v}
        for k, v in sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    threat_count_result = await db.execute(
        select(func.count()).select_from(ThreatIntelligence)
    )
    threat_count = threat_count_result.scalar()

    return DashboardSummary(
        total_logs_24h=logs_24h,
        total_alerts_24h=alerts_24h,
        critical_alerts=critical_alerts,
        top_sources=top_sources,
        severity_breakdown=severity_counts,
        threat_indicators_count=threat_count,
    )


@router.get("/timeline")
async def get_timeline(hours: int = 24, db: AsyncSession = Depends(get_db)):
    now = datetime.now(timezone.utc)
    start_time = now - timedelta(hours=hours)

    logs_result = await db.execute(
        select(LogEntry).where(LogEntry.timestamp >= start_time)
    )
    logs = logs_result.scalars().all()

    timeline = {}
    for log in logs:
        hour_key = log.timestamp.strftime("%Y-%m-%d %H:00")
        if hour_key not in timeline:
            timeline[hour_key] = {"logs": 0, "alerts": 0}
        timeline[hour_key]["logs"] += 1

    alerts_result = await db.execute(
        select(Alert).where(Alert.created_at >= start_time)
    )
    alerts = alerts_result.scalars().all()
    for alert in alerts:
        hour_key = alert.created_at.strftime("%Y-%m-%d %H:00")
        if hour_key not in timeline:
            timeline[hour_key] = {"logs": 0, "alerts": 0}
        timeline[hour_key]["alerts"] += 1

    sorted_timeline = [{"time": k, **v} for k, v in sorted(timeline.items())]

    return {"timeline": sorted_timeline, "hours": hours}
