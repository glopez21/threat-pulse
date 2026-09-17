"""
Alert routing service.

Handles routing alerts to appropriate channels based on severity and configuration.
"""

import hashlib
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from app.channels import BaseChannel, channel_registry
from app.config import settings
from app.database import async_session_factory
from app.models.alert import AlertRecord, NotificationLog
from app.schemas.alerts import AlertEvent, SeverityLevel
from app.services.lifecycle import ACTIVE_STATUSES

logger = logging.getLogger(__name__)


def dedupe_key(alert: AlertEvent) -> str | None:
    """
    Stable identity for an alert so repeated/fan-out copies collapse together.

    Two alerts with the same title/source/source_ip/user are treated as the
    same underlying condition even if timestamps differ.
    """
    try:
        raw = "|".join(
            [
                (alert.source or "unknown").strip().lower(),
                (alert.title or "").strip().lower(),
                (alert.source_ip or "").strip().lower(),
                (alert.user or "").strip().lower(),
            ]
        )
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()
    except Exception as e:
        logger.debug(f"dedupe_key failed: {e}")
        return None


class AlertRouter:
    """
    Routes alerts to appropriate notification channels.

    Supports:
    - Severity-based automatic routing
    - Explicit channel selection
    - Channel filtering by name

    Usage:
        router = AlertRouter()
        results = await router.route_alert(alert)
    """

    def __init__(self):
        """
        Initialize the alert router.

        Loads routing configuration from settings.
        """
        self.routing_rules: dict[SeverityLevel, list[str]] = {
            SeverityLevel.CRITICAL: settings.routing_critical_channels,
            SeverityLevel.HIGH: settings.routing_high_channels,
            SeverityLevel.MEDIUM: settings.routing_medium_channels,
            SeverityLevel.LOW: settings.routing_low_channels,
            SeverityLevel.INFO: settings.routing_info_channels,
        }
        # channel names already warned as missing (log each once, not per alert)
        self._warned_channels: set = set()

    def get_channels_for_severity(self, severity: SeverityLevel) -> list[str]:
        """
        Get channel names configured for a severity level.

        Args:
            severity: Alert severity level

        Returns:
            List of channel names
        """
        return self.routing_rules.get(severity, [])

    async def route_alert(
        self,
        alert: AlertEvent,
        explicit_channels: list[str] | None = None,
        record_id: int | None = None,
    ) -> dict[str, bool]:
        """
        Route an alert to appropriate channels.

        Args:
            alert: Alert event to route
            explicit_channels: Optional list of channel names to use
                              (overrides severity-based routing)
            record_id: If set, reuse this existing AlertRecord (endpoint path)
                       instead of creating/updating one here.

        Returns:
            Dictionary mapping channel names to success status
        """
        results = {}

        # Determine which channels to use
        if explicit_channels:
            channel_names = explicit_channels
        else:
            severity = (
                alert.severity
                if isinstance(alert.severity, SeverityLevel)
                else SeverityLevel(alert.severity)
            )
            channel_names = self.get_channels_for_severity(severity)

        # Store/de-duplicate the alert record
        alert_record = await self._store_alert_record(alert, record_id=record_id)

        # Propagate the TP record id into the alert so downstream channels
        # (notably the Augur webhook) reference the Tier-1 alert by its
        # canonical id, enabling Augur's reverse callbacks to target it.
        if alert_record and not alert.alert_id:
            alert.alert_id = str(alert_record.id)

        # Route to each channel
        for channel_name in channel_names:
            channel = channel_registry.get_channel(channel_name)

            if not channel:
                if channel_name not in self._warned_channels:
                    logger.warning(f"Channel not found: {channel_name}")
                    self._warned_channels.add(channel_name)
                results[channel_name] = False
                continue

            if not channel.enabled:
                logger.debug(f"Channel disabled: {channel_name}")
                results[channel_name] = False
                continue

            # Send the alert
            success = await self._send_to_channel(channel, alert, alert_record)
            results[channel_name] = success

        return results

    async def _store_alert_record(
        self, alert: AlertEvent, record_id: int | None = None
    ) -> AlertRecord | None:
        """
        Store (or update) alert in database for auditing.

        Applies deduplication: if an active record with the same identity key
        was first seen within the configured window, its occurrence counter is
        incremented instead of inserting a new row. This bounds the alert
        table against hot/fan-out noise while preserving history via the
        counter and last-seen timestamps.
        """
        try:
            now = datetime.now(UTC)
            async with async_session_factory() as session:
                # Path 1: endpoint already created the record; reuse it.
                if record_id is not None:
                    existing = await session.get(AlertRecord, record_id)
                    if existing:
                        record = existing
                    else:
                        record = AlertRecord(
                            external_id=alert.alert_id,
                            title=alert.title,
                            message=alert.message,
                            severity=(
                                alert.severity.value
                                if isinstance(alert.severity, SeverityLevel)
                                else alert.severity
                            ),
                            source=alert.source,
                            source_ip=alert.source_ip,
                            user=alert.user,
                            alert_metadata=alert.metadata,
                            incident_id=alert.metadata.get("incident_id"),
                            occurrence_count=1,
                            first_seen_at=now,
                            last_seen_at=now,
                        )
                        session.add(record)
                        await session.commit()
                        await session.refresh(record)
                        return record
                else:
                    # Path 2: subscriber path - dedupe against active records.
                    key = dedupe_key(alert)
                    record = None
                    if key:
                        window = datetime.now(UTC) - timedelta(
                            seconds=settings.dedupe_window_seconds
                        )
                        result = await session.execute(
                            select(AlertRecord)
                            .where(
                                AlertRecord.dedupe_key == key,
                                AlertRecord.status.in_(list(ACTIVE_STATUSES)),
                                AlertRecord.last_seen_at >= window,
                            )
                            .order_by(AlertRecord.last_seen_at.desc())
                            .limit(1)
                        )
                        record = result.scalars().first()
                    if record is not None:
                        record.occurrence_count = (record.occurrence_count or 1) + 1
                        record.last_seen_at = now
                        message = alert.message or record.message
                        if message and message != record.message:
                            record.message = f"{record.message}\n… {message[:2000]}"
                        record.alert_metadata = {
                            **(record.alert_metadata or {}),
                            "last_merged_title": alert.title,
                            "last_merged_id": alert.alert_id,
                        }
                        await session.commit()
                        await session.refresh(record)
                        logger.info(
                            "Dedup merged alert '%s' into existing record #%s " "(occurrences=%s)",
                            alert.title[:60],
                            record.id,
                            record.occurrence_count,
                        )
                        return record
                    record = AlertRecord(
                        external_id=alert.alert_id,
                        title=alert.title,
                        message=alert.message,
                        severity=(
                            alert.severity.value
                            if isinstance(alert.severity, SeverityLevel)
                            else alert.severity
                        ),
                        source=alert.source,
                        source_ip=alert.source_ip,
                        user=alert.user,
                        alert_metadata=alert.metadata,
                        incident_id=alert.metadata.get("incident_id"),
                        dedupe_key=key,
                        occurrence_count=1,
                        first_seen_at=now,
                        last_seen_at=now,
                    )
                    session.add(record)
                    await session.commit()
                    await session.refresh(record)
                    return record
                return record
        except Exception as e:
            logger.error(f"Error storing alert record: {e}")
            return None

    async def _send_to_channel(
        self, channel: BaseChannel, alert: AlertEvent, alert_record: AlertRecord | None
    ) -> bool:
        """
        Send alert to a specific channel and log the result.

        Args:
            channel: Channel to send to
            alert: Alert event
            alert_record: Database record for this alert

        Returns:
            True if sent successfully
        """
        success = False

        try:
            # Use async send method if available
            if hasattr(channel, "send_async"):
                success = await channel.send_async(alert)
            else:
                success = channel.send(alert)
        except Exception as e:
            logger.error(f"Error sending to {channel.name}: {e}")
            success = False

        # Log the notification attempt
        await self._log_notification(
            channel_name=channel.name, alert=alert, success=success, alert_record=alert_record
        )

        return success

    async def _log_notification(
        self,
        channel_name: str,
        alert: AlertEvent,
        success: bool,
        alert_record: AlertRecord | None,
    ) -> None:
        """
        Log notification attempt to database.

        Args:
            channel_name: Name of the channel
            alert: Alert event
            success: Whether sending succeeded
            alert_record: Associated alert record
        """
        try:
            async with async_session_factory() as session:
                log = NotificationLog(
                    alert_id=alert.alert_id or f"alert-{datetime.now(UTC).timestamp()}",
                    channel_type=channel_name,
                    status="sent" if success else "failed",
                    error_message=None if success else "Send failed",
                    channel_config_id=None,  # Would need lookup from registry
                )
                session.add(log)
                await session.commit()
        except Exception as e:
            logger.error(f"Error logging notification: {e}")


# Global router instance
alert_router = AlertRouter()
