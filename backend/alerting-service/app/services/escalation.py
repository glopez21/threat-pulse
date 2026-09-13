"""
Escalation service: forward a TP alert to the Augur tier-2 hub.

Shared by the analyst escalate endpoint (POST /api/v1/alerts/{id}/escalate)
and the subscriber's automatic escalation path for high/critical detections,
so both produce identical Augur events and lifecycle state.
"""

import logging
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.channels import create_channel_from_config
from app.models.alert import AlertRecord, ChannelConfig
from app.schemas.alerts import AlertEvent
from app.services.lifecycle import ESCALATED, validate_transition

logger = logging.getLogger(__name__)


async def forward_escalation(
    db: AsyncSession,
    record: AlertRecord,
    notes: str = "",
    analyst: str = "",
) -> tuple[bool, str, str]:
    """
    Forward a persisted alert to Augur as an escalation and move it to
    ``escalated`` so Augur's accepted/resolved callbacks can drive it.

    Args:
        db: Async session owning ``record``.
        record: The alert record to escalate (must be loaded in ``db``).
        notes: Optional analyst/automation note attached to the escalation.
        analyst: Optional attribution for the escalation.

    Returns:
        ``(ok, error_code, message)`` where ``error_code`` is one of
        ``""`` (success), ``"transition"``, ``"no_channel"``,
        ``"create_channel"``, ``"forward_failed"``.
    """
    try:
        validate_transition(record.status, ESCALATED)
    except Exception as e:  # noqa: BLE001 - TransitionError maps to 409
        return False, "transition", str(e)

    config_result = await db.execute(
        select(ChannelConfig).where(ChannelConfig.name == "augur")
    )
    config = config_result.scalar_one_or_none()
    if not config:
        return False, "no_channel", "No 'augur' channel configured"

    channel = create_channel_from_config(
        config.channel_type,
        {
            "config": config.config,
            "enabled": True,
            "severity_min": config.severity_min,
        },
    )
    if not channel:
        return False, "create_channel", "Configured 'augur' channel could not be instantiated"

    escalation_id = f"tp-alert-{record.id}"

    event = AlertEvent(
        title=record.title,
        message=record.message,
        severity=record.severity,
        source=record.source,
        source_ip=record.source_ip,
        user=record.user,
        metadata={
            **(record.alert_metadata or {}),
            "escalation_id": escalation_id,
            "notes": notes,
            "occurrences": record.occurrence_count or 1,
            "first_seen_at": record.first_seen_at.isoformat()
            if record.first_seen_at
            else None,
            "tp_alert_id": record.id,
        },
        alert_id=f"alert-{record.id}",
    )
    if analyst:
        event.metadata["analyst"] = analyst

    try:
        success = await channel.send_async(event)
    except Exception as e:  # noqa: BLE001 - best-effort forwarding
        logger.error(f"Error escalating alert {record.id} to Augur: {e}")
        success = False

    if not success:
        return False, "forward_failed", "Failed to forward alert to Augur"

    now = datetime.now(UTC)
    record.status = ESCALATED
    record.forwarded_to_augur = True
    record.augur_forwarded_at = now
    record.escalation_id = escalation_id
    if analyst:
        record.analyst = analyst
    if notes:
        record.analyst_notes = notes

    await db.commit()
    await db.refresh(record)
    logger.info("Escalated alert #%s to Augur (escalation_id=%s)", record.id, escalation_id)
    return True, "", ""

