from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from datetime import datetime, timedelta

from app.core.database import get_db
from app.schemas.siem import (
    LogEntryCreate,
    LogEntryResponse,
    LogStats,
    LogBatchRequest,
)
from app.models.security import LogEntry
from app.services.security_service import LogProcessor, ThreatDetector

router = APIRouter()


async def _process_log_entry(log_data: LogEntryCreate, db: AsyncSession) -> LogEntry:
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
    await db.commit()
    await db.refresh(log)

    alerts = await ThreatDetector.check_log(db, log)
    for alert in alerts:
        db.add(alert)
    await db.commit()

    return log


@router.post("", response_model=LogEntryResponse, status_code=status.HTTP_201_CREATED)
async def ingest_log(log_data: LogEntryCreate, db: AsyncSession = Depends(get_db)):
    log = await _process_log_entry(log_data, db)
    return log


@router.post("/batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_logs_batch(batch: LogBatchRequest, db: AsyncSession = Depends(get_db)):
    if not batch.logs:
        raise HTTPException(status_code=400, detail="No logs provided")

    ingested_ids = []
    for entry in batch.logs[:1000]:
        log = await _process_log_entry(entry, db)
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
    db: AsyncSession = Depends(get_db),
):
    stmt = select(LogEntry)

    if level:
        stmt = stmt.where(LogEntry.level == level)
    if source:
        stmt = stmt.where(LogEntry.source_name.ilike(f"%{source}%"))
    if category:
        stmt = stmt.where(LogEntry.category == category)
    if ip_address:
        stmt = stmt.where(LogEntry.ip_address == ip_address)
    if user:
        stmt = stmt.where(LogEntry.user.ilike(f"%{user}%"))
    if start_time:
        stmt = stmt.where(LogEntry.timestamp >= start_time)
    if end_time:
        stmt = stmt.where(LogEntry.timestamp <= end_time)

    stmt = stmt.order_by(LogEntry.timestamp.desc()).offset(skip).limit(limit)
    result = await db.execute(stmt)
    return result.scalars().all()


@router.get("/stats", response_model=LogStats)
async def get_log_stats(
    hours: int = Query(default=24, ge=1, le=168), db: AsyncSession = Depends(get_db)
):
    start_time = datetime.utcnow() - timedelta(hours=hours)

    result = await db.execute(select(LogEntry).where(LogEntry.timestamp >= start_time))
    logs = result.scalars().all()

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
async def get_log(log_id: int, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(LogEntry).where(LogEntry.id == log_id))
    log = result.scalar_one_or_none()
    if not log:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Log not found"
        )
    return log
