from uuid import UUID

from db.database import async_session_factory
from db.models import UebaAlert, UserScore
from fastapi import APIRouter, Depends, HTTPException, Query
from ingestion.auth_consumer import AuthEventConsumer
from ingestion.data_consumer import DataEventConsumer
from ingestion.net_consumer import NetEventConsumer
from ingestion.proc_consumer import ProcEventConsumer
from lifecycle import (
    ASSIGNED,
    DEFERRED,
    REOPENED,
    RESOLVED,
    TransitionError,
    validate_transition,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from api.schemas import (
    AlertListResponse,
    AlertStatusUpdate,
    AuthEventPayload,
    DataEventPayload,
    IngestResponse,
    NetEventPayload,
    ProcEventPayload,
    ScoreTimelineResponse,
    UebaAlertResponse,
    UserListResponse,
    UserScoreResponse,
    UserSummaryResponse,
)

router = APIRouter()


def _to_alert_response(a: UebaAlert) -> UebaAlertResponse:
    return UebaAlertResponse(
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
        analyst=a.analyst,
        analyst_notes=a.analyst_notes,
        analyzed_at=a.analyzed_at,
        assigned_to=a.assigned_to,
        assigned_at=a.assigned_at,
        resolved_at=a.resolved_at,
        deferred_at=a.deferred_at,
        reopened_at=a.reopened_at,
        deferred_to=a.deferred_to,
    )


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


@router.get("/users", response_model=UserListResponse)
async def list_users(
    limit: int = Query(default=50, le=500),
    db: AsyncSession = Depends(get_db),
):
    """
    List tracked users with their current overall risk summary.

    Each user's overall score is the maximum observed across all behavior
    axes, with the triggering axes and most-recent activity time derived
    from their stored UEBA scores.
    """
    result = await db.execute(select(UserScore).order_by(UserScore.timestamp.desc()).limit(2000))
    rows = result.scalars().all()

    alert_result = await db.execute(
        select(UebaAlert).order_by(UebaAlert.timestamp.desc()).limit(2000)
    )
    alert_rows = alert_result.scalars().all()

    users: dict = {}
    for r in rows:
        entry = users.setdefault(
            r.user_id,
            {"score": 0.0, "axes": {}, "last_activity": r.timestamp},
        )
        entry["score"] = max(entry["score"], r.score or 0.0)
        entry["axes"].setdefault(r.axis, 0.0)
        entry["axes"][r.axis] = max(entry["axes"][r.axis], r.score or 0.0)
        if r.timestamp and (not entry.get("last_activity") or r.timestamp > entry["last_activity"]):
            entry["last_activity"] = r.timestamp

    for a in alert_rows:
        if not a.user_id:
            continue
        entry = users.setdefault(
            a.user_id,
            {"score": 0.0, "axes": {}, "last_activity": a.timestamp},
        )
        entry["score"] = max(entry["score"], a.score or 0.0)
        if a.axis:
            entry["axes"].setdefault(a.axis, 0.0)
            entry["axes"][a.axis] = max(entry["axes"][a.axis], a.score or 0.0)
        if a.timestamp and (not entry.get("last_activity") or a.timestamp > entry["last_activity"]):
            entry["last_activity"] = a.timestamp

    summaries = []
    for user_id, entry in sorted(users.items(), key=lambda kv: kv[1]["score"], reverse=True):
        axes_triggered = [
            axis
            for axis, score in sorted(entry["axes"].items(), key=lambda kv: kv[1], reverse=True)
            if score >= 0.5
        ] or [max(entry["axes"], key=entry["axes"].get, default="")]
        score = entry["score"]
        if score >= 0.9:
            severity = "critical"
        elif score >= 0.7:
            severity = "high"
        elif score >= 0.4:
            severity = "medium"
        else:
            severity = "low"
        summaries.append(
            UserSummaryResponse(
                id=user_id,
                username=user_id,
                score=round(score, 2),
                severity=severity,
                axes_triggered=axes_triggered,
                last_activity=entry["last_activity"],
            )
        )

    return UserListResponse(users=summaries[:limit], total=len(summaries))


@router.get("/users/{user_id}/score", response_model=UserScoreResponse)
async def get_user_score(
    user_id: str, axis: str | None = Query(default="all"), db: AsyncSession = Depends(get_db)
):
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
    axis: str | None = Query(default="all"),
    limit: int = Query(default=100, le=1000),
    db: AsyncSession = Depends(get_db),
):
    stmt = (
        select(UserScore)
        .where(UserScore.user_id == user_id)
        .order_by(UserScore.timestamp.desc())
        .limit(limit)
    )
    if axis != "all":
        stmt = stmt.where(UserScore.axis == axis)

    result = await db.execute(stmt)
    scores = result.scalars().all()

    from api.schemas import ScoreTimelinePoint

    return ScoreTimelineResponse(
        user_id=user_id,
        points=[
            ScoreTimelinePoint(
                timestamp=s.timestamp, score=s.score, axis=s.axis, features=s.features or {}
            )
            for s in scores
        ],
    )


@router.get("/alerts", response_model=AlertListResponse)
async def list_alerts(
    status: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    user_id: str | None = Query(default=None),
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
        alerts=[_to_alert_response(a) for a in alerts],
        total=total,
    )


@router.patch("/alerts/{alert_id}")
async def update_alert_status(
    alert_id: UUID, update: AlertStatusUpdate, db: AsyncSession = Depends(get_db)
):
    result = await db.execute(select(UebaAlert).where(UebaAlert.id == alert_id))
    alert = result.scalar_one_or_none()
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    try:
        target = validate_transition(alert.status, update.status)
    except TransitionError as e:
        raise HTTPException(status_code=409, detail=e.message)

    from datetime import UTC, datetime

    now = datetime.now(UTC)
    alert.status = target
    if update.analyst:
        alert.analyst = update.analyst
    if update.notes:
        alert.analyst_notes = update.notes
    alert.analyzed_at = now

    if target == ASSIGNED:
        if not update.assignee:
            raise HTTPException(
                status_code=422,
                detail="assignee is required when transitioning to 'assigned'",
            )
        alert.assigned_to = update.assignee
        alert.assigned_at = now
    elif target == RESOLVED:
        alert.resolved_at = now
    elif target == DEFERRED:
        alert.deferred_at = now
        alert.deferred_to = update.deferred_to
    elif target == REOPENED:
        alert.reopened_at = now
        alert.resolved_at = None
    if target != DEFERRED:
        alert.deferred_to = None

    await db.flush()

    return {"status": "updated", "alert_id": str(alert_id), "alert": _to_alert_response(alert)}
