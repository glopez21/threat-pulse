from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import List
from datetime import datetime, timedelta

from app.core.database import get_db
from app.schemas.siem import DashboardSummary
from app.models.security import LogEntry, Alert, ThreatIntelligence

router = APIRouter()


@router.get("/summary", response_model=DashboardSummary)
async def get_dashboard_summary(db: Session = Depends(get_db)):
    now = datetime.utcnow()
    last_24h = now - timedelta(hours=24)

    logs_24h = db.query(LogEntry).filter(LogEntry.timestamp >= last_24h).count()
    alerts_24h = db.query(Alert).filter(Alert.created_at >= last_24h).count()
    critical_alerts = (
        db.query(Alert)
        .filter(Alert.severity == "critical", Alert.status == "open")
        .count()
    )

    logs = db.query(LogEntry).filter(LogEntry.timestamp >= last_24h).all()

    source_counts = {}
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    for log in logs:
        source_counts[log.source] = source_counts.get(log.source, 0) + 1

    alerts = db.query(Alert).filter(Alert.created_at >= last_24h).all()
    for alert in alerts:
        sev = alert.severity.lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

    top_sources = [
        {"source": k, "count": v}
        for k, v in sorted(source_counts.items(), key=lambda x: x[1], reverse=True)[:5]
    ]

    threat_count = db.query(ThreatIntelligence).count()

    return DashboardSummary(
        total_logs_24h=logs_24h,
        total_alerts_24h=alerts_24h,
        critical_alerts=critical_alerts,
        top_sources=top_sources,
        severity_breakdown=severity_counts,
        threat_indicators_count=threat_count,
    )


@router.get("/timeline")
async def get_timeline(hours: int = 24, db: Session = Depends(get_db)):
    now = datetime.utcnow()
    start_time = now - timedelta(hours=hours)

    logs = db.query(LogEntry).filter(LogEntry.timestamp >= start_time).all()

    timeline = {}
    for log in logs:
        hour_key = log.timestamp.strftime("%Y-%m-%d %H:00")
        if hour_key not in timeline:
            timeline[hour_key] = {"logs": 0, "alerts": 0}
        timeline[hour_key]["logs"] += 1

    alerts = db.query(Alert).filter(Alert.created_at >= start_time).all()
    for alert in alerts:
        hour_key = alert.created_at.strftime("%Y-%m-%d %H:00")
        if hour_key not in timeline:
            timeline[hour_key] = {"logs": 0, "alerts": 0}
        timeline[hour_key]["alerts"] += 1

    sorted_timeline = [{"time": k, **v} for k, v in sorted(timeline.items())]

    return {"timeline": sorted_timeline, "hours": hours}
