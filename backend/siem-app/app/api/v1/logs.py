import asyncio
import json
import logging
import re
from fastapi import APIRouter, Depends, HTTPException, status, Query
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from typing import List, Optional
from datetime import datetime, timedelta, timezone

import redis.asyncio as redis

from app.core.database import get_db
from app.core.config import settings
from app.schemas.siem import (
    LogEntryCreate,
    LogEntryResponse,
    LogStats,
    LogBatchRequest,
)
from app.models.security import LogEntry, DetectionRule
from app.services.security_service import LogProcessor, ThreatDetector
from app.services.ueba_forwarder import forward_to_ueba

logger = logging.getLogger(__name__)
router = APIRouter()

_redis_pool: Optional[redis.Redis] = None


async def _get_redis() -> redis.Redis:
    global _redis_pool
    if _redis_pool is None:
        try:
            _redis_pool = redis.from_url(
                settings.REDIS_URL,
                encoding="utf-8",
                decode_responses=True,
                socket_keepalive=True,
                health_check_interval=30,
            )
            await _redis_pool.ping()
        except Exception as e:
            logger.warning("Redis not available for event publishing: %s", e)
            return None
    return _redis_pool


SEVERITY_MAP = {
    "critical": "critical", "crit": "critical",
    "error": "high", "err": "high",
    "warning": "medium", "warn": "medium",
    "info": "low", "informational": "low",
    "debug": "info", "trace": "info",
}


async def _publish_siem_event(log: LogEntry) -> None:
    r = await _get_redis()
    if r is None:
        return
    try:
        severity = SEVERITY_MAP.get((log.level or "").lower(), "info")
        event = {
            "id": log.id,
            "timestamp": log.timestamp.isoformat() if log.timestamp else None,
            "level": log.level,
            "severity": severity,
            "source": log.source_name,
            "message": log.message,
            "ip_address": log.ip_address,
            "user": log.user,
            "category": log.category,
            "raw_data": log.raw_data,
            "normalized_data": log.normalized_data,
        }
        await r.publish(settings.CORRELATION_CHANNEL, json.dumps(event))
    except Exception as e:
        logger.debug("Failed to publish event to Redis: %s", e)


async def _publish_alert(alert) -> None:
    r = await _get_redis()
    if r is None:
        return
    try:
        event = {
            "id": alert.id,
            "title": alert.title,
            "description": alert.description,
            "severity": alert.severity,
            "status": alert.status,
            "source_ip": alert.source_ip,
            "destination_ip": alert.destination_ip,
            "rule_id": alert.rule_id,
            "log_entry_id": alert.log_entry_id,
            "created_at": alert.created_at.isoformat() if alert.created_at else None,
        }
        await r.publish(settings.ALERT_CHANNEL, json.dumps(event))
    except Exception as e:
        logger.debug("Failed to publish alert to Redis: %s", e)


async def _process_log_entry(log_data: LogEntryCreate, db: AsyncSession) -> LogEntry:
    if not log_data.timestamp:
        log_data.timestamp = datetime.now(timezone.utc)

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

    for alert in alerts:
        asyncio.ensure_future(_publish_alert(alert))

    asyncio.ensure_future(_publish_siem_event(log))
    asyncio.ensure_future(forward_to_ueba(log))

    return log


@router.post("", response_model=LogEntryResponse, status_code=status.HTTP_201_CREATED)
async def ingest_log(log_data: LogEntryCreate, db: AsyncSession = Depends(get_db)):
    log = await _process_log_entry(log_data, db)
    return log


@router.post("/batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_logs_batch(batch: LogBatchRequest, db: AsyncSession = Depends(get_db)):
    if not batch.logs:
        raise HTTPException(status_code=400, detail="No logs provided")

    logs_in = batch.logs[:1000]

    # Bulk insert: normalize in memory, single commit for all rows
    log_objs = []
    for entry in logs_in:
        if not entry.timestamp:
            entry.timestamp = datetime.now(timezone.utc)
        normalized = LogProcessor.normalize_log(entry.model_dump(exclude_none=True))
        log_objs.append(
            LogEntry(
                timestamp=entry.timestamp,
                level=normalized.get("level", entry.level),
                source_name=entry.source,
                message=entry.message,
                raw_data=entry.raw_data,
                normalized_data=normalized,
                ip_address=entry.ip_address or normalized.get("ip_address"),
                user=entry.user,
                category=normalized.get("category", entry.category),
            )
        )
    db.add_all(log_objs)
    await db.commit()

    # Detection: load enabled rules once, match in memory
    result = await db.execute(select(DetectionRule).where(DetectionRule.is_enabled == True))
    rules = result.scalars().all()

    new_alerts: list = []
    for log in log_objs:
        alerts = await _match_rules(db, rules, log)
        for alert in alerts:
            db.add(alert)
            new_alerts.append(alert)
    if new_alerts:
        await db.commit()

    for alert in new_alerts:
        asyncio.ensure_future(_publish_alert(alert))

    for log in log_objs:
        asyncio.ensure_future(_publish_siem_event(log))
        asyncio.ensure_future(forward_to_ueba(log))

    return {"ingested": len(log_objs), "log_ids": [log.id for log in log_objs]}


async def _match_rules(db: AsyncSession, rules, log: LogEntry) -> list:
    """In-memory equivalent of ThreatDetector.check_log without per-entry rule queries."""
    from app.models.security import Alert, ThreatIntelligence
    from app.services.security_service import _publish_to_correlation

    alerts = []
    for rule in rules:
        matched = False
        if rule.pattern:
            try:
                if re.search(rule.pattern, log.message, re.IGNORECASE):
                    matched = True
            except re.error:
                pass
        if not matched and rule.conditions:
            conditions = rule.conditions
            if conditions.get("level") and log.level == conditions["level"]:
                matched = True
            if conditions.get("category") and log.category == conditions["category"]:
                matched = True
            if conditions.get("ip_blacklist") and log.ip_address:
                ti = await db.execute(
                    select(ThreatIntelligence).where(
                        ThreatIntelligence.indicator_value == log.ip_address,
                        ThreatIntelligence.indicator_type == "ip",
                    )
                )
                if ti.scalar_one_or_none():
                    matched = True
        if matched:
            alerts.append(
                Alert(
                    title=f"{rule.name} - {log.source}",
                    description=f"Detected by rule: {rule.description or rule.name}",
                    severity=rule.severity,
                    status="open",
                    rule_id=rule.id,
                    log_entry_id=log.id,
                    source_ip=log.ip_address,
                )
            )

    _publish_to_correlation(log)
    return alerts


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
    start_time = datetime.now(timezone.utc) - timedelta(hours=hours)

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
        time_range={"start": start_time, "end": datetime.now(timezone.utc)},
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
