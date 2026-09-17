"""
Slack notification channel using Incoming Webhooks.

Sends formatted Slack messages with rich formatting and attachments.
"""

import logging
from typing import Any

import httpx

from app.channels.base import BaseChannel
from app.schemas.alerts import AlertEvent, SeverityLevel

logger = logging.getLogger(__name__)


class SlackChannel(BaseChannel):
    """
    Slack notification channel using Incoming Webhooks.

    Sends alerts to Slack with rich formatting, color-coded severity,
    and optional fields.

    Configuration options:
        - webhook_url: Slack incoming webhook URL (required)
        - channel: Override default channel (optional)
        - username: Bot username (default: ThreatPulse Alerts)
        - avatar_url: Bot avatar URL (optional)
    """

    name = "slack"

    def __init__(self, config: dict[str, Any] | None = None, **kwargs):
        """
        Initialize Slack channel.

        Args:
            config: Slack configuration dictionary
            **kwargs: Additional arguments passed to BaseChannel
        """
        super().__init__(config=config, **kwargs)

        self.webhook_url = self.config.get("webhook_url", "")
        self.channel = self.config.get("channel")
        self.username = self.config.get("username", "ThreatPulse Alerts")
        self.avatar_url = self.config.get("avatar_url")

    def _severity_to_color(self, severity: str) -> str:
        """
        Convert severity to Slack attachment color.

        Args:
            severity: Severity level string

        Returns:
            Hex color code for Slack attachment
        """
        color_map = {
            "critical": "#dc2626",  # Red
            "high": "#ea580c",  # Orange
            "medium": "#ca8a04",  # Yellow
            "low": "#16a34a",  # Green
            "info": "#2563eb",  # Blue
        }
        return color_map.get(severity.lower(), "#6b7280")

    def _format_message_impl(self, alert: AlertEvent) -> dict[str, Any]:
        """
        Format alert as a Slack message payload.

        Creates a rich Slack message with:
        - Title with severity emoji
        - Color-coded attachment
        - Relevant fields

        Args:
            alert: Alert event to format

        Returns:
            Slack webhook payload dictionary
        """
        severity = alert.severity.value if hasattr(alert.severity, "value") else alert.severity

        # Build fields for Slack attachment
        fields = [
            {"title": "Severity", "value": severity.upper(), "short": True},
            {"title": "Source", "value": alert.source, "short": True},
        ]

        # Add MITRE techniques if present
        if alert.metadata.get("mitre_techniques"):
            techniques = ", ".join(alert.metadata["mitre_techniques"])
            fields.append({"title": "MITRE ATT&CK", "value": techniques, "short": False})

        # Add event count if present
        if alert.metadata.get("event_count"):
            fields.append(
                {"title": "Events", "value": str(alert.metadata["event_count"]), "short": True}
            )

        # Add kill chain stage if present
        if alert.metadata.get("kill_chain_stage"):
            fields.append(
                {
                    "title": "Kill Chain Stage",
                    "value": alert.metadata["kill_chain_stage"],
                    "short": True,
                }
            )

        # Add source IP if present
        if alert.source_ip:
            fields.append({"title": "Source IP", "value": alert.source_ip, "short": True})

        # Build payload
        payload = {
            "username": self.username,
            "attachments": [
                {
                    "color": self._severity_to_color(severity),
                    "blocks": [
                        {
                            "type": "header",
                            "text": {
                                "type": "plain_text",
                                "text": f"🚨 {alert.title}",
                                "emoji": True,
                            },
                        },
                        {
                            "type": "section",
                            "text": {"type": "mrkdwn", "text": f"```{alert.message}```"},
                        },
                        {"type": "divider"},
                        {
                            "type": "context",
                            "elements": [
                                {
                                    "type": "mrkdwn",
                                    "text": f"*Severity:* {severity.upper()} | *Source:* {alert.source}",  # noqa: E501
                                }
                            ],
                        },
                    ],
                }
            ],
        }

        # Add channel override if specified
        if self.channel:
            payload["channel"] = self.channel

        # Add avatar if specified
        if self.avatar_url:
            payload["icon_url"] = self.avatar_url

        return payload

    async def _send_async(self, payload: dict[str, Any]) -> bool:
        """
        Send Slack message asynchronously.

        Args:
            payload: Slack webhook payload

        Returns:
            True if sent successfully
        """
        if not self.webhook_url:
            logger.error("[slack] No webhook URL configured")
            return False

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(self.webhook_url, json=payload)

                if response.status_code == 200:
                    return True
                else:
                    logger.error(f"[slack] API error: {response.status_code} - {response.text}")
                    return False

        except httpx.RequestError as e:
            logger.error(f"[slack] Request error: {e}")
            return False
        except Exception as e:
            logger.error(f"[slack] Unexpected error: {e}")
            return False

    def _send_impl(self, payload: dict[str, Any]) -> bool:
        """
        Synchronous wrapper for async send.

        Args:
            payload: Slack webhook payload

        Returns:
            True if sent successfully
        """
        import asyncio

        try:
            return asyncio.run(self._send_async(payload))
        except Exception as e:
            logger.error(f"[slack] Error: {e}")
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
            logger.error(f"[slack] Error sending alert: {e}")
            return False

    async def test_async(self) -> bool:
        """
        Test the Slack channel with a test message.

        Returns:
            True if test succeeded
        """
        test_alert = AlertEvent(
            title="Test Alert from ThreatPulse",
            message="This is a test notification to verify the Slack integration is working correctly.",  # noqa: E501
            severity=SeverityLevel.INFO,
            source="ThreatPulse Alerting Service",
        )
        return await self.send_async(test_alert)
