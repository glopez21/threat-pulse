"""
Alert routing service.

Handles routing alerts to appropriate channels based on severity and configuration.
"""

import logging
from typing import Dict, List, Optional
from datetime import datetime, timezone

from app.channels import channel_registry, BaseChannel
from app.schemas.alerts import AlertEvent, SeverityLevel
from app.config import settings
from app.database import async_session_factory
from app.models.alert import NotificationLog, AlertRecord


logger = logging.getLogger(__name__)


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
        self.routing_rules = {
            SeverityLevel.CRITICAL: settings.routing_critical_channels,
            SeverityLevel.HIGH: settings.routing_high_channels,
            SeverityLevel.MEDIUM: settings.routing_medium_channels,
            SeverityLevel.LOW: settings.routing_low_channels,
            SeverityLevel.INFO: settings.routing_info_channels,
        }
        # channel names already warned as missing (log each once, not per alert)
        self._warned_channels: set = set()

    def get_channels_for_severity(self, severity: SeverityLevel) -> List[str]:
        """
        Get channel names configured for a severity level.

        Args:
            severity: Alert severity level

        Returns:
            List of channel names
        """
        return self.routing_rules.get(severity, [])

    async def route_alert(
        self, alert: AlertEvent, explicit_channels: Optional[List[str]] = None
    ) -> Dict[str, bool]:
        """
        Route an alert to appropriate channels.

        Args:
            alert: Alert event to route
            explicit_channels: Optional list of channel names to use
                              (overrides severity-based routing)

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

        # Store alert record
        alert_record = await self._store_alert_record(alert)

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

    async def _store_alert_record(self, alert: AlertEvent) -> Optional[AlertRecord]:
        """
        Store alert in database for auditing.

        Args:
            alert: Alert event to store

        Returns:
            Created AlertRecord or None on error
        """
        try:
            async with async_session_factory() as session:
                record = AlertRecord(
                    external_id=alert.alert_id,
                    title=alert.title,
                    message=alert.message,
                    severity=alert.severity.value
                    if isinstance(alert.severity, SeverityLevel)
                    else alert.severity,
                    source=alert.source,
                    source_ip=alert.source_ip,
                    user=alert.user,
                    alert_metadata=alert.metadata,
                    incident_id=alert.metadata.get("incident_id"),
                )
                session.add(record)
                await session.commit()
                await session.refresh(record)
                return record
        except Exception as e:
            logger.error(f"Error storing alert record: {e}")
            return None

    async def _send_to_channel(
        self, channel: BaseChannel, alert: AlertEvent, alert_record: Optional[AlertRecord]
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
        alert_record: Optional[AlertRecord],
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
                    alert_id=alert.alert_id or f"alert-{datetime.now(timezone.utc).timestamp()}",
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
