"""
Discord notification channel using Webhooks.

Sends formatted Discord embeds with rich formatting and color coding.
"""

import logging
from typing import Any

import httpx

from app.channels.base import BaseChannel
from app.schemas.alerts import AlertEvent, SeverityLevel

logger = logging.getLogger(__name__)


class DiscordChannel(BaseChannel):
    """
    Discord notification channel using Webhooks.

    Sends alerts as Discord embeds with:
    - Color-coded severity
    - Author with optional avatar
    - Rich field formatting
    - Footer with timestamp

    Configuration options:
        - webhook_url: Discord webhook URL (required)
        - username: Webhook username override (optional)
        - avatar_url: Webhook avatar URL (optional)
    """

    name = "discord"

    def __init__(self, config: dict[str, Any] | None = None, **kwargs):
        """
        Initialize Discord channel.

        Args:
            config: Discord configuration dictionary
            **kwargs: Additional arguments passed to BaseChannel
        """
        super().__init__(config=config, **kwargs)

        self.webhook_url = self.config.get("webhook_url", "")
        self.username = self.config.get("username", "ThreatPulse Alerts")
        self.avatar_url = self.config.get("avatar_url")

    def _severity_to_color(self, severity: str) -> int:
        """
        Convert severity to Discord embed color.

        Args:
            severity: Severity level string

        Returns:
            Integer color value (RGB as integer)
        """
        # Discord uses decimal color values
        color_map = {
            "critical": 0xDC2626,  # Red
            "high": 0xEA580C,  # Orange
            "medium": 0xCA8A04,  # Yellow/Gold
            "low": 0x16A34A,  # Green
            "info": 0x2563EB,  # Blue
        }
        return color_map.get(severity.lower(), 0x6B7280)

    def _format_message_impl(self, alert: AlertEvent) -> dict[str, Any]:
        """
        Format alert as a Discord webhook payload with embeds.

        Creates a rich Discord embed with:
        - Color-coded severity bar
        - Title and description
        - Fields for key information
        - Footer with timestamp

        Args:
            alert: Alert event to format

        Returns:
            Discord webhook payload dictionary
        """
        severity = alert.severity.value if hasattr(alert.severity, "value") else alert.severity

        # Build embed fields
        fields = []

        # Severity field
        fields.append({"name": "Severity", "value": severity.upper(), "inline": True})

        # Source field
        fields.append({"name": "Source", "value": alert.source, "inline": True})

        # Add MITRE techniques if present
        if alert.metadata.get("mitre_techniques"):
            techniques = ", ".join(alert.metadata["mitre_techniques"])
            fields.append({"name": "MITRE ATT&CK", "value": techniques, "inline": False})

        # Add event count if present
        if alert.metadata.get("event_count"):
            fields.append(
                {
                    "name": "Matched Events",
                    "value": str(alert.metadata["event_count"]),
                    "inline": True,
                }
            )

        # Add kill chain stage if present
        if alert.metadata.get("kill_chain_stage"):
            fields.append(
                {
                    "name": "Kill Chain Stage",
                    "value": alert.metadata["kill_chain_stage"],
                    "inline": True,
                }
            )

        # Add source IP if present
        if alert.source_ip:
            fields.append({"name": "Source IP", "value": f"`{alert.source_ip}`", "inline": True})

        # Build timestamp
        timestamp = alert.metadata.get("timestamp", "")

        # Build the embed
        embed = {
            "title": alert.title,
            "description": alert.message,
            "color": self._severity_to_color(severity),
            "fields": fields,
            "footer": {"text": "ThreatPulse Alerting Service"},
        }

        # Add timestamp if available
        if timestamp:
            embed["timestamp"] = timestamp

        # Build full payload
        payload = {"username": self.username, "embeds": [embed]}

        # Add avatar if specified
        if self.avatar_url:
            payload["avatar_url"] = self.avatar_url

        return payload

    async def _send_async(self, payload: dict[str, Any]) -> bool:
        """
        Send Discord message asynchronously.

        Args:
            payload: Discord webhook payload

        Returns:
            True if sent successfully
        """
        if not self.webhook_url:
            logger.error("[discord] No webhook URL configured")
            return False

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(self.webhook_url, json=payload)

                # Discord returns 204 No Content on success
                if response.status_code == 204:
                    return True
                else:
                    logger.error(f"[discord] API error: {response.status_code} - {response.text}")
                    return False

        except httpx.RequestError as e:
            logger.error(f"[discord] Request error: {e}")
            return False
        except Exception as e:
            logger.error(f"[discord] Unexpected error: {e}")
            return False

    def _send_impl(self, payload: dict[str, Any]) -> bool:
        """
        Synchronous wrapper for async send.

        Args:
            payload: Discord webhook payload

        Returns:
            True if sent successfully
        """
        import asyncio

        try:
            return asyncio.run(self._send_async(payload))
        except Exception as e:
            logger.error(f"[discord] Error: {e}")
            return False

    async def send_async(self, alert: AlertEvent) -> bool:
        """
        Async version of send for use in FastAPI routes.

        Args:
            alert: Alert event to send

        Returns:
            True if sent successfully
        """
        if not self.enabled:
            return False

        if not self._check_rate_limit():
            return False

        try:
            payload = self._format_message_impl(alert)
            return await self._send_async(payload)
        except Exception as e:
            logger.error(f"[discord] Error sending alert: {e}")
            return False

    async def test_async(self) -> bool:
        """
        Test the Discord channel with a test message.

        Returns:
            True if test succeeded
        """
        test_alert = AlertEvent(
            title="Test Alert from ThreatPulse",
            message="This is a test notification to verify the Discord integration is working correctly.",  # noqa: E501
            severity=SeverityLevel.INFO,
            source="ThreatPulse Alerting Service",
        )
        return await self.send_async(test_alert)
