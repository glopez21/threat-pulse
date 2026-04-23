from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy.orm import Session
from typing import List, Optional
from datetime import datetime, timedelta

from app.core.database import get_db
from app.schemas.siem import (
    LogEntryCreate,
    LogEntryResponse,
    LogStats,
    DetectionRuleCreate,
    DetectionRuleResponse,
    RuleTestRequest,
    RuleTestResponse,
    AlertResponse,
    AlertStats,
    LogBatchRequest,
)
from app.models.security import LogEntry, DetectionRule, Alert, LogSource
from app.services.security_service import LogProcessor, ThreatDetector, AlertManager

router = APIRouter()


def _process_log_entry(log_data: LogEntryCreate, db: Session) -> LogEntry:
    if not log_data.timestamp:
        log_data.timestamp = datetime.utcnow()

    normalized = LogProcessor.normalize_log(log_data.model_dump(exclude_none=True))

    log = LogEntry(
        timestamp=log_data.timestamp,
        level=normalized.get("level", log_data.level),
        source_name=log_data.source,
        message=log_data.message,
        raw_data=log_data.raw_data,
        normalized_data=normalized,
        ip_address=log_data.ip_address or normalized.get("ip_address"),
        user=log_data.user,
        category=normalized.get("category", log_data.category),
    )
    db.add(log)
    db.commit()
    db.refresh(log)

    alerts = ThreatDetector.check_log(db, log)
    for alert in alerts:
        db.add(alert)
    db.commit()

    return log


@router.post("", response_model=LogEntryResponse, status_code=status.HTTP_201_CREATED)
async def ingest_log(log_data: LogEntryCreate, db: Session = Depends(get_db)):
    log = _process_log_entry(log_data, db)
    return log


@router.post("/batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_logs_batch(batch: LogBatchRequest, db: Session = Depends(get_db)):
    if not batch.logs:
        raise HTTPException(status_code=400, detail="No logs provided")

    ingested_ids = []
    for entry in batch.logs[:1000]:
        log = _process_log_entry(entry, db)
        ingested_ids.append(log.id)

    return {"ingested": len(ingested_ids), "log_ids": ingested_ids}


@router.get("", response_model=List[LogEntryResponse])
async def search_logs(
    level: Optional[str] = None,
    source: Optional[str] = None,
    category: Optional[str] = None,
    ip_address: Optional[str] = None,
    user: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    skip: int = 0,
    limit: int = 50,
    db: Session = Depends(get_db),
):
    query = db.query(LogEntry)

    if level:
        query = query.filter(LogEntry.level == level)
    if source:
        query = query.filter(LogEntry.source_name.ilike(f"%{source}%"))
    if category:
        query = query.filter(LogEntry.category == category)
    if ip_address:
        query = query.filter(LogEntry.ip_address == ip_address)
    if user:
        query = query.filter(LogEntry.user.ilike(f"%{user}%"))
    if start_time:
        query = query.filter(LogEntry.timestamp >= start_time)
    if end_time:
        query = query.filter(LogEntry.timestamp <= end_time)

    logs = query.order_by(LogEntry.timestamp.desc()).offset(skip).limit(limit).all()
    return logs


@router.get("/stats", response_model=LogStats)
async def get_log_stats(
    hours: int = Query(default=24, ge=1, le=168), db: Session = Depends(get_db)
):
    start_time = datetime.utcnow() - timedelta(hours=hours)

    logs = db.query(LogEntry).filter(LogEntry.timestamp >= start_time).all()

    by_level = {}
    by_source = {}
    by_category = {}

    for log in logs:
        by_level[log.level] = by_level.get(log.level, 0) + 1
        by_source[log.source_name] = by_source.get(log.source_name, 0) + 1
        if log.category:
            by_category[log.category] = by_category.get(log.category, 0) + 1

    return LogStats(
        total_logs=len(logs),
        by_level=by_level,
        by_source=by_source,
        by_category=by_category,
        time_range={"start": start_time, "end": datetime.utcnow()},
    )


@router.get("/{log_id}", response_model=LogEntryResponse)
async def get_log(log_id: int, db: Session = Depends(get_db)):
    log = db.query(LogEntry).filter(LogEntry.id == log_id).first()
    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Log not found"
        )
    return log
