"""
Alert API routes.

Provides REST endpoints for alert management.
"""

import logging
from datetime import UTC, datetime

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.channels import create_channel_from_config
from app.database import get_db
from app.models.alert import AlertRecord, ChannelConfig, NotificationLog
from app.schemas.alerts import (
    AlertAnalyzeRequest,
    AlertCreate,
    AlertEvent,
    AlertFalsePositiveRequest,
    AlertForwardRequest,
    AlertResponse,
    AlertStatus,
    AlertTransitionRequest,
    SeverityLevel,
)
from app.services.alert_router import alert_router
from app.services.alert_router import dedupe_key as _dedupe_key
from app.services.attention import fetch_needs_attention
from app.services.escalation import (
    _fetch_related_alerts,
    fetch_related_counts,
    forward_escalation,
)
from app.services.lifecycle import (
    ASSIGNED,
    DEFERRED,
    ESCALATED,
    REOPENED,
    RESOLVED,
    TransitionError,
    available_transitions,
    validate_transition,
)
from app.services.ops_metrics import counts_as_triage, fetch_ops_metrics


def dedupe_key_for(alert: AlertCreate) -> str | None:
    from app.schemas.alerts import AlertEvent as _AE  # noqa: N814

    return _dedupe_key(
        _AE(
            title=alert.title,
            message=alert.message,
            severity=alert.severity,
            source=alert.source,
            source_ip=alert.source_ip,
            user=alert.user,
            metadata=alert.metadata,
        )
    )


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
        occurrence_count=record.occurrence_count or 1,
        first_seen_at=record.first_seen_at,
        last_seen_at=record.last_seen_at,
        assigned_to=record.assigned_to,
        assigned_at=record.assigned_at,
        resolved_at=record.resolved_at,
        escalated_at=record.augur_forwarded_at,
        escalation_id=record.escalation_id,
        augur_case_id=record.augur_case_id,
        augur_case_url=record.augur_case_url,
        closed_at=record.closed_at,
        deferred_at=record.deferred_at,
        deferred_to=record.deferred_to,
        triaged_at=record.triaged_at,
        false_positive=record.false_positive,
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
    now = datetime.now(UTC)
    record = AlertRecord(
        title=alert.title,
        message=alert.message,
        severity=alert.severity.value,
        source=alert.source,
        source_ip=alert.source_ip,
        user=alert.user,
        metadata=alert.metadata,
        incident_id=alert.incident_id,
        dedupe_key=dedupe_key_for(alert),
        occurrence_count=1,
        first_seen_at=now,
        last_seen_at=now,
    )

    db.add(record)
    await db.commit()
    await db.refresh(record)

    # Set alert_id for logging
    alert_event.alert_id = f"alert-{record.id}"

    # Send alert in background (reusing the record created above)
    background_tasks.add_task(alert_router.route_alert, alert_event, explicit_channels, record.id)

    return _to_response(record)


@router.get("/", response_model=list[AlertResponse])
async def list_alerts(
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=500),
    severity: SeverityLevel | None = None,
    source: str | None = None,
    status: AlertStatus | None = None,
    db: AsyncSession = Depends(get_db),
):
    """
    List alerts with optional filtering.

    Args:
        skip: Number of records to skip (pagination)
        limit: Maximum number of records to return
        severity: Filter by severity level
        source: Filter by source
        status: Filter by lifecycle status
        db: Database session

    Returns:
        List of alerts
    """
    query = select(AlertRecord).order_by(desc(AlertRecord.created_at), desc(AlertRecord.id))

    if severity:
        query = query.where(AlertRecord.severity == severity.value)
    if source:
        query = query.where(AlertRecord.source == source)
    if status:
        query = query.where(AlertRecord.status == status.value)

    query = query.offset(skip).limit(limit)

    result = await db.execute(query)
    records = result.scalars().all()

    return [_to_response(r) for r in records]


@router.get("/related/counts")
async def related_alerts_counts(
    ids: str = Query(..., description="Comma-separated alert ids"),
    db: AsyncSession = Depends(get_db),
):
    """Batch related-alert counts (same IP/user in the last day) for a set of alerts."""
    try:
        parsed = [int(tok.strip()) for tok in ids.split(",") if tok.strip()]
    except ValueError:
        raise HTTPException(status_code=422, detail="ids must be comma-separated integers")
    if not parsed:
        return {"counts": {}}
    result = await db.execute(select(AlertRecord).where(AlertRecord.id.in_(parsed)))
    counts = await fetch_related_counts(db, list(result.scalars().all()))
    return {"counts": {str(k): v for k, v in counts.items()}}


@router.get("/needs_attention")
async def needs_attention(
    limit: int = Query(100, ge=1, le=500),
    db: AsyncSession = Depends(get_db),
):
    """Alerts needing an analyst's eyes, with the reasons surfaced per row.

    Covers untriaged-past-SLA, escalated with no Augur case backfilled,
    reopened, and recent failed notifications (UI "needs attention" filter).
    """
    items = await fetch_needs_attention(db, limit=limit)
    return {
        "alerts": [
            {
                **_to_response(item["alert"]).model_dump(),
                "reasons": item["reasons"],
                "failed_channels": item["failed_channels"],
            }
            for item in items
        ]
    }


@router.get("/stats")
async def alert_statistics(
    hours: int = Query(24, ge=1, le=168),
    db: AsyncSession = Depends(get_db),
):
    """Ops digest over the trailing ``hours``: queue throughput + time-to-triage.

    Mirrors the notifications/stats style for the UI ops metrics strip —
    today's triaged/assigned/escalated/closed/deferred/reopened, false
    positives, mean time to first triage and to resolution.
    """
    return await fetch_ops_metrics(db, hours=hours)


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


@router.get("/{alert_id}/related")
async def get_related_alerts(alert_id: int, db: AsyncSession = Depends(get_db)):
    """Related alert groups (same IP/user in the last day) for escalation context.

    Mirrors the related_alerts block that escalation packages carry, so the UI
    can surface the same chain without escalating.
    """
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    related = await _fetch_related_alerts(db, record)
    return {"alert_id": alert_id, "related": related}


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

    try:
        target = validate_transition(record.status, body.status)
    except TransitionError as e:
        raise HTTPException(status_code=409, detail=e.message)

    record.status = target
    record.analyst = body.analyst
    record.analyst_notes = body.notes or record.analyst_notes
    now = datetime.now(UTC)
    record.analyzed_at = now
    if counts_as_triage(target) and record.triaged_at is None:
        record.triaged_at = now
    if target == ASSIGNED and body.analyst:
        record.assigned_to = body.analyst
        record.assigned_at = datetime.now(UTC)
    if target == RESOLVED:
        record.resolved_at = datetime.now(UTC)
        record.closed_at = datetime.now(UTC)
    if target == DEFERRED:
        record.deferred_at = datetime.now(UTC)
        record.deferred_to = body.deferred_to
    else:
        record.deferred_to = None

    await db.commit()
    await db.refresh(record)
    return _to_response(record)


@router.patch("/{alert_id}/transition", response_model=AlertResponse)
async def transition_alert(
    alert_id: int,
    body: AlertTransitionRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Advance the alert through its lifecycle using the canonical state machine.

    Examples:
        target=triaged       -> acknowledge & start triage
        target=assigned      -> hand to an assignee (requires ``assignee``)
        target=resolving     -> actively investigating
        target=resolved      -> handled at Tier 1
        target=escalated     -> escalated to Augur (use POST /escalate for the
                                actual forward; this marks intent)
        target=reopened      -> reopened from a terminal state
    """
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    try:
        target = validate_transition(record.status, body.target.value)
    except TransitionError as e:
        raise HTTPException(status_code=409, detail=e.message)

    now = datetime.now(UTC)
    record.status = target
    if body.analyst:
        record.analyst = body.analyst
    if body.notes:
        record.analyst_notes = body.notes or record.analyst_notes
    record.analyzed_at = now
    if counts_as_triage(target) and record.triaged_at is None:
        record.triaged_at = now

    if target == ASSIGNED:
        if not body.assignee:
            raise HTTPException(
                status_code=422,
                detail="assignee is required when transitioning to 'assigned'",
            )
        record.assigned_to = body.assignee
        record.assigned_at = now
    elif target == RESOLVED:
        record.resolved_at = now
        record.closed_at = now
    elif target == ESCALATED:
        record.forwarded_to_augur = True
        record.augur_forwarded_at = now
    elif target == REOPENED:
        record.reopened_at = now
        record.resolved_at = None
        record.closed_at = None
    elif target == DEFERRED:
        record.deferred_at = now
        record.deferred_to = body.deferred_to
    if target != DEFERRED:
        record.deferred_to = None

    await db.commit()
    await db.refresh(record)
    return _to_response(record)


@router.patch("/{alert_id}/false-positive", response_model=AlertResponse)
async def set_false_positive(
    alert_id: int,
    body: AlertFalsePositiveRequest,
    db: AsyncSession = Depends(get_db),
):
    """Mark / unmark an alert as a false positive (analyst verdict)."""
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    record.false_positive = body.false_positive
    record.analyzed_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(record)
    return _to_response(record)


@router.post("/{alert_id}/escalate", response_model=AlertResponse)
async def escalate_alert(
    alert_id: int,
    body: AlertForwardRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Escalate an alert to the Augur tier-2 hub.

    Builds a structured EscalationPackage (evidence, UEBA context, related
    alerts, case timeline), delivers it to Augur's dedicated escalation
    endpoint, records the escalation ids, and moves the alert to
    ``escalated`` (transitioning to ``in_augur`` once Augur accepts via
    callback or analyst confirmation).

    Raises:
        HTTPException 404: Alert not found
        HTTPException 409: Transition not allowed from current state
        HTTPException 503: Augur escalation endpoint not configured
        HTTPException 502: Augur endpoint rejected the payload
    """
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    ok, error_code, message = await forward_escalation(
        db, record, notes=body.notes or "", analyst=body.analyst or ""
    )
    if not ok:
        if error_code == "transition":
            raise HTTPException(status_code=409, detail=message)
        if error_code == "not_configured":
            raise HTTPException(status_code=503, detail=message)
        raise HTTPException(status_code=502, detail=message)

    return _to_response(record)


@router.get("/{alert_id}/transitions")
async def get_alert_transitions(alert_id: int, db: AsyncSession = Depends(get_db)):
    """
    Return the lifecycle states reachable from this alert's current state.
    """
    result = await db.execute(select(AlertRecord).where(AlertRecord.id == alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    return {
        "alert_id": record.id,
        "current": record.status,
        "available": available_transitions(record.status),
    }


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
    config_result = await db.execute(select(ChannelConfig).where(ChannelConfig.name == "augur"))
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
    record.augur_forwarded_at = datetime.now(UTC)
    if body.analyst:
        record.analyst = body.analyst or record.analyst
    if body.notes:
        record.analyst_notes = body.notes

    await db.commit()
    await db.refresh(record)
    return _to_response(record)
