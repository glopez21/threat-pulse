"""
Telegram notification channel using the Bot API.

Sends formatted messages with HTML/Markdown support.
"""

import logging
from typing import Any, cast

import httpx

from app.channels.base import BaseChannel
from app.schemas.alerts import AlertEvent, SeverityLevel

logger = logging.getLogger(__name__)


class TelegramChannel(BaseChannel):
    """
    Telegram notification channel using Bot API.

    Sends alerts as formatted messages with:
    - HTML formatting support
    - Severity-based emojis
    - Compact inline layout

    Configuration options:
        - bot_token: Telegram bot token (required)
        - chat_id: Target chat ID (required)
        - parse_mode: Message format - "HTML" or "Markdown" (default: HTML)
    """

    name = "telegram"

    def __init__(self, config: dict[str, Any] | None = None, **kwargs):
        """
        Initialize Telegram channel.

        Args:
            config: Telegram configuration dictionary
            **kwargs: Additional arguments passed to BaseChannel
        """
        super().__init__(config=config, **kwargs)

        self.bot_token = self.config.get("bot_token", "")
        self.chat_id = self.config.get("chat_id", "")
        self.parse_mode = self.config.get("parse_mode", "HTML")

        # Build API URL
        if self.bot_token:
            self.api_url = f"https://api.telegram.org/bot{self.bot_token}"
        else:
            self.api_url = ""

    def _escape_html(self, text: str) -> str:
        """
        Escape special HTML characters.

        Args:
            text: Text to escape

        Returns:
            HTML-escaped text
        """
        # Telegram HTML escape rules
        escape_map = {
            "&": "&amp;",
            "<": "&lt;",
            ">": "&gt;",
        }
        for char, escaped in escape_map.items():
            text = text.replace(char, escaped)
        return text

    def _severity_emoji(self, severity: str) -> str:
        """
        Get emoji for severity level.

        Args:
            severity: Severity level string

        Returns:
            Emoji string
        """
        emoji_map = {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🟢",
            "info": "🔵",
        }
        return emoji_map.get(severity.lower(), "🔵")

    def _format_message_impl(self, alert: AlertEvent) -> dict[str, Any]:
        """
        Format alert as a Telegram message.

        Creates a compact HTML-formatted message with:
        - Bold title with severity emoji
        - Formatted message body
        - Key details in separate lines

        Args:
            alert: Alert event to format

        Returns:
            Telegram API payload dictionary
        """
        severity = alert.severity.value if hasattr(alert.severity, "value") else alert.severity
        emoji = self._severity_emoji(severity)

        # Build message text
        lines = [
            f"<b>{emoji} {self._escape_html(alert.title)}</b>",
            "",
            f"<b>Message:</b> {self._escape_html(alert.message[:500])}",  # Limit message length
            "",
            f"<b>Severity:</b> {severity.upper()}",
            f"<b>Source:</b> {self._escape_html(alert.source)}",
        ]

        # Add MITRE techniques if present
        if alert.metadata.get("mitre_techniques"):
            techniques = ", ".join(alert.metadata["mitre_techniques"])
            lines.append(f"<b>MITRE ATT&amp;CK:</b> {self._escape_html(techniques)}")

        # Add event count if present
        if alert.metadata.get("event_count"):
            lines.append(f"<b>Events:</b> {alert.metadata['event_count']}")

        # Add kill chain stage if present
        if alert.metadata.get("kill_chain_stage"):
            lines.append(
                f"<b>Kill Chain:</b> {self._escape_html(alert.metadata['kill_chain_stage'])}"
            )

        # Add source IP if present
        if alert.source_ip:
            lines.append(f"<b>Source IP:</b> <code>{self._escape_html(alert.source_ip)}</code>")

        # Add timestamp if available
        if alert.metadata.get("timestamp"):
            lines.append(f"<b>Time:</b> {alert.metadata['timestamp']}")

        message_text = "\n".join(lines)

        return {
            "chat_id": self.chat_id,
            "text": message_text,
            "parse_mode": self.parse_mode,
            "disable_web_page_preview": True,
        }

    async def _send_async(self, payload: dict[str, Any]) -> bool:
        """
        Send Telegram message asynchronously.

        Args:
            payload: Telegram API payload

        Returns:
            True if sent successfully
        """
        if not self.api_url or not self.chat_id:
            logger.error("[telegram] Bot token or chat ID not configured")
            return False

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(f"{self.api_url}/sendMessage", json=payload)

                data = response.json()

                if response.status_code == 200 and data.get("ok"):
                    return True
                else:
                    error_desc = data.get("description", "Unknown error")
                    logger.error(f"[telegram] API error: {error_desc}")
                    return False

        except httpx.RequestError as e:
            logger.error(f"[telegram] Request error: {e}")
            return False
        except Exception as e:
            logger.error(f"[telegram] Unexpected error: {e}")
            return False

    def _send_impl(self, payload: dict[str, Any]) -> bool:
        """
        Synchronous wrapper for async send.

        Args:
            payload: Telegram API payload

        Returns:
            True if sent successfully
        """
        import asyncio

        try:
            return asyncio.run(self._send_async(payload))
        except Exception as e:
            logger.error(f"[telegram] Error: {e}")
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
            logger.error(f"[telegram] Error sending alert: {e}")
            return False

    async def test_async(self) -> bool:
        """
        Test the Telegram channel with a test message.

        Returns:
            True if test succeeded
        """
        test_alert = AlertEvent(
            title="Test Alert from ThreatPulse",
            message="This is a test notification to verify the Telegram integration is working correctly.",  # noqa: E501
            severity=SeverityLevel.INFO,
            source="ThreatPulse Alerting Service",
        )
        return await self.send_async(test_alert)

    async def get_me(self) -> dict[str, Any] | None:
        """
        Get bot information to verify the token is valid.

        Returns:
            Bot info dict if successful, None otherwise
        """
        if not self.api_url:
            return None

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.get(f"{self.api_url}/getMe")
                data = response.json()

                if response.status_code == 200 and data.get("ok"):
                    return cast("dict[str, Any] | None", data.get("result"))
                return None
        except Exception:
            return None
