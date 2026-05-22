import uuid
from datetime import datetime
from typing import Optional
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ueba_service.api.schemas import (
    AlertListResponse,
    AlertStatusUpdate,
    AuthEventPayload,
    DataEventPayload,
    IngestResponse,
    NetEventPayload,
    ProcEventPayload,
    ScoreTimelineResponse,
    UebaAlertResponse,
    UserScoreResponse,
)
from ueba_service.db.database import async_session_factory
from ueba_service.db.models import AuthEvent, DataEvent, NetEvent, ProcEvent, UebaAlert, UserScore
from ueba_service.ingestion.auth_consumer import AuthEventConsumer
from ueba_service.ingestion.data_consumer import DataEventConsumer
from ueba_service.ingestion.net_consumer import NetEventConsumer
from ueba_service.ingestion.proc_consumer import ProcEventConsumer

router = APIRouter()


async def get_db():
    async with async_session_factory() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise


@router.post("/ingest/auth", response_model=IngestResponse)
async def ingest_auth(payload: AuthEventPayload, db: AsyncSession = Depends(get_db)):
    consumer = AuthEventConsumer()
    event_id = await consumer.handle(payload, db)
    return IngestResponse(event_id=str(event_id))


@router.post("/ingest/network", response_model=IngestResponse)
async def ingest_network(payload: NetEventPayload, db: AsyncSession = Depends(get_db)):
    consumer = NetEventConsumer()
    event_id = await consumer.handle(payload, db)
    return IngestResponse(event_id=str(event_id))


@router.post("/ingest/data", response_model=IngestResponse)
async def ingest_data(payload: DataEventPayload, db: AsyncSession = Depends(get_db)):
    consumer = DataEventConsumer()
    event_id = await consumer.handle(payload, db)
    return IngestResponse(event_id=str(event_id))


@router.post("/ingest/process", response_model=IngestResponse)
async def ingest_process(payload: ProcEventPayload, db: AsyncSession = Depends(get_db)):
    consumer = ProcEventConsumer()
    event_id = await consumer.handle(payload, db)
    return IngestResponse(event_id=str(event_id))


@router.get("/users/{user_id}/score", response_model=UserScoreResponse)
async def get_user_score(user_id: str, axis: Optional[str] = Query(default="all"), db: AsyncSession = Depends(get_db)):
    stmt = (
        select(UserScore)
        .where(UserScore.user_id == user_id)
        .order_by(UserScore.timestamp.desc())
        .limit(1)
    )
    if axis != "all":
        stmt = stmt.where(UserScore.axis == axis)

    result = await db.execute(stmt)
    score = result.scalars().first()
    if not score:
        raise HTTPException(status_code=404, detail="No score found for user")

    return UserScoreResponse(
        user_id=score.user_id,
        axis=score.axis,
        score=score.score,
        features=score.features or {},
        timestamp=score.timestamp,
    )


@router.get("/users/{user_id}/timeline", response_model=ScoreTimelineResponse)
async def get_user_timeline(
    user_id: str,
    axis: Optional[str] = Query(default="all"),
    limit: int = Query(default=100, le=1000),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(UserScore).where(UserScore.user_id == user_id).order_by(UserScore.timestamp.desc()).limit(limit)
    if axis != "all":
        stmt = stmt.where(UserScore.axis == axis)

    result = await db.execute(stmt)
    scores = result.scalars().all()

    from ueba_service.api.schemas import ScoreTimelinePoint

    return ScoreTimelineResponse(
        user_id=user_id,
        points=[
            ScoreTimelinePoint(timestamp=s.timestamp, score=s.score, axis=s.axis, features=s.features or {})
            for s in scores
        ],
    )


@router.get("/alerts", response_model=AlertListResponse)
async def list_alerts(
    status: Optional[str] = Query(default=None),
    severity: Optional[str] = Query(default=None),
    user_id: Optional[str] = Query(default=None),
    limit: int = Query(default=50, le=500),
    offset: int = Query(default=0),
    db: AsyncSession = Depends(get_db),
):
    stmt = select(UebaAlert).order_by(UebaAlert.timestamp.desc())
    count_stmt = select(func.count(UebaAlert.id))

    if status:
        stmt = stmt.where(UebaAlert.status == status)
        count_stmt = count_stmt.where(UebaAlert.status == status)
    if severity:
        stmt = stmt.where(UebaAlert.severity == severity)
        count_stmt = count_stmt.where(UebaAlert.severity == severity)
    if user_id:
        stmt = stmt.where(UebaAlert.user_id == user_id)
        count_stmt = count_stmt.where(UebaAlert.user_id == user_id)

    total_result = await db.execute(count_stmt)
    total = total_result.scalar()

    stmt = stmt.offset(offset).limit(limit)
    result = await db.execute(stmt)
    alerts = result.scalars().all()

    return AlertListResponse(
        alerts=[
            UebaAlertResponse(
                id=str(a.id),
                user_id=a.user_id,
                timestamp=a.timestamp,
                score=a.score,
                severity=a.severity,
                title=a.title,
                detail=a.detail,
                evidence=a.evidence,
                recommended_action=a.recommended_action,
                status=a.status,
                rule_name=a.rule_name,
                axis=a.axis,
            )
            for a in alerts
        ],
        total=total,
    )


@router.patch("/alerts/{alert_id}")
async def update_alert_status(alert_id: UUID, update: AlertStatusUpdate, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(UebaAlert).where(UebaAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    alert.status = update.status
    await db.flush()
    return {"status": "updated", "alert_id": str(alert_id)}
