"""
Inbound webhook receivers.

The Augur tier-2 hub posts lifecycle callbacks here when an escalated
ThreatPulse case changes state, so ThreatPulse (the Tier-1 system of record)
can update its alert without polling.

Augur also mirrors every ingested alert back to this endpoint as an event
echo (``event_type=threatpulse_alert``). Echoes carry no alert id and are
acknowledged without changing alert state.
"""

import logging
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Body, Depends, Header, HTTPException
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.config import settings
from app.database import get_db
from app.models.alert import AlertRecord
from app.schemas.alerts import AugurWebhookPayload
from app.services.lifecycle import (
    CLOSED_BY_AUGUR,
    IN_AUGUR,
    REOPENED,
    TransitionError,
    validate_transition,
)

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/webhooks", tags=["webhooks"])

# Augur event -> target TP lifecycle state
EVENT_TARGETS = {
    "accepted": IN_AUGUR,
    "in_progress": IN_AUGUR,
    "resolved": CLOSED_BY_AUGUR,
    "closed": CLOSED_BY_AUGUR,
    "rejected": REOPENED,
}


def classify_augur_payload(payload: dict[str, Any]) -> str:
    """
    Classify an inbound body from Augur.

    Returns ``"lifecycle"`` for incident callbacks (have ``alert_id`` and
    ``event``), ``"echo"`` for mirrored event feeds (any ``threatpulse_*``
    event_type -- re-forwarded alerts, escalation events), or ``"unknown"``.
    """
    if payload.get("event") and "alert_id" in payload:
        return "lifecycle"
    if str(payload.get("event_type") or "").startswith("threatpulse"):
        return "echo"
    return "unknown"


async def _apply_lifecycle_callback(payload: dict, db: AsyncSession) -> dict:
    """Validate and apply a lifecycle callback produced by Augur."""
    try:
        body = AugurWebhookPayload(**payload)
    except ValidationError:
        raise HTTPException(status_code=422, detail="Malformed Augur callback")

    result = await db.execute(select(AlertRecord).where(AlertRecord.id == body.alert_id))
    record = result.scalar_one_or_none()

    if not record:
        raise HTTPException(status_code=404, detail="Alert not found")

    # Metadata-only callback: Augur analysts commented on the case. Append the
    # note and refresh case refs, but never touch the lifecycle state.
    if (body.event or "").lower() == "note":
        if not body.note:
            raise HTTPException(status_code=422, detail="note event requires a note")
        now = datetime.now(UTC)
        if not record.forwarded_to_augur:
            record.forwarded_to_augur = True
            record.augur_forwarded_at = now
        if body.case_id:
            record.augur_case_id = body.case_id
        if body.case_url:
            record.augur_case_url = body.case_url
        record.analyst_notes = "\n".join(
            [record.analyst_notes or "", f"[augur] {body.note}"]
        ).strip()
        await db.commit()
        await db.refresh(record)
        logger.info(
            "Augur note appended to alert #%s (case=%s)",
            record.id,
            record.augur_case_id,
        )
        return {
            "ok": True,
            "alert_id": record.id,
            "status": record.status,
            "case_id": record.augur_case_id,
        }

    target = EVENT_TARGETS.get((body.event or "").lower())
    if not target:
        raise HTTPException(
            status_code=422,
            detail=f"Unsupported Augur event: {body.event}",
        )

    current = record.status or "open"
    previous = current

    # admitted even when the state machine would reject:
    #  - same-state callbacks (e.g. in_progress while already in_augur) = no-op
    #  - closing/resolved callbacks arriving after an in-flight escalation
    effective: str | None = None
    if current == target:
        effective = current
    elif target == CLOSED_BY_AUGUR and current in ("escalated", REOPENED, IN_AUGUR):
        effective = target
    else:
        try:
            effective = validate_transition(current, target)
        except TransitionError as e:
            logger.warning("Augur callback for alert #%s ignored: %s", record.id, e.message)
            raise HTTPException(status_code=409, detail=e.message)

    now = datetime.now(UTC)

    if not record.forwarded_to_augur:
        record.forwarded_to_augur = True
        record.augur_forwarded_at = now
    if body.case_id:
        record.augur_case_id = body.case_id
    if body.case_url:
        record.augur_case_url = body.case_url

    record.status = effective
    if body.note:
        record.analyst_notes = "\n".join(
            [record.analyst_notes or "", f"[augur] {body.note}"]
        ).strip()

    if effective == IN_AUGUR:
        record.forwarded_to_augur = True
        record.augur_forwarded_at = now
    elif effective == CLOSED_BY_AUGUR:
        record.resolved_at = now
        record.closed_at = now
    elif effective == REOPENED:
        record.reopened_at = now
        record.resolved_at = None
        record.closed_at = None

    await db.commit()
    await db.refresh(record)
    logger.info(
        "Augur callback applied to alert #%s: %s -> %s (case=%s)",
        record.id,
        previous,
        effective,
        body.case_id,
    )
    return {
        "ok": True,
        "alert_id": record.id,
        "status": record.status,
        "case_id": record.augur_case_id,
    }


@router.post("/augur")
async def augur_callback(
    body: dict[str, Any] = Body(...),
    x_threatpulse_token: str = Header(default=""),
    db: AsyncSession = Depends(get_db),
):
    """
    Receives callbacks from the Augur tier-2 hub.

    Requires the configured ``augur_callback_token`` via the
    ``X-ThreatPulse-Token`` header (config: AUGUR_CALLBACK_TOKEN). When the
    token is not configured, callback processing is disabled and a 503 is
    returned so Augur can retry later.

    Lifecycle callbacks update the alert state (in_augur / closed_by_augur /
    reopened). Event echoes are acknowledged and discarded.
    """
    if not settings.augur_callback_token:
        raise HTTPException(
            status_code=503,
            detail="Augur callbacks are not enabled (AUGUR_CALLBACK_TOKEN unset)",
        )
    if x_threatpulse_token != settings.augur_callback_token:
        raise HTTPException(status_code=401, detail="Invalid callback token")

    kind = classify_augur_payload(body)
    if kind == "echo":
        logger.debug(
            "Ignoring Augur event echo (event_type=%s, id=%s)",
            body.get("event_type"),
            body.get("id"),
        )
        return {"ok": True, "handled": False, "event_type": body.get("event_type")}
    if kind == "lifecycle":
        return await _apply_lifecycle_callback(body, db)
    raise HTTPException(status_code=422, detail="Unsupported Augur payload")
