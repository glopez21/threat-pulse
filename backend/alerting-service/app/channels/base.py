"""
Base channel class for notification providers.

All notification channels inherit from this class and implement the `send` method.
"""

import time
import logging
from abc import ABC, abstractmethod
from typing import Optional, Dict, Any
from dataclasses import dataclass

from app.schemas.alerts import AlertEvent, SeverityLevel


logger = logging.getLogger(__name__)


@dataclass
class AlertMessage:
    """
    Formatted alert message for delivery.

    Attributes:
        title: Alert title
        body: Alert body/message
        severity: Alert severity level
        timestamp: ISO format timestamp
        source: Source system name
        metadata: Additional alert metadata
    """

    title: str
    body: str
    severity: str
    timestamp: str
    source: str
    metadata: Dict[str, Any]


class BaseChannel(ABC):
    """
    Abstract base class for all notification channels.

    Subclasses must implement:
        - _send_impl(): The actual sending logic
        - _format_message(): Format the alert for this channel

    The base class provides:
        - Rate limiting
        - Error handling
        - Logging

    Attributes:
        name: Channel identifier
        config: Channel-specific configuration
        enabled: Whether the channel is active
        rate_limit: Maximum messages per minute
    """

    name: str = "base"

    def __init__(
        self, config: Optional[Dict[str, Any]] = None, enabled: bool = True, rate_limit: int = 60
    ):
        """
        Initialize the channel.

        Args:
            config: Channel-specific configuration dictionary
            enabled: Whether to send notifications
            rate_limit: Maximum messages per minute (default 60)
        """
        self.config = config or {}
        self.enabled = enabled
        self.rate_limit = rate_limit
        self._last_send_time: float = 0
        self._min_interval: float = 60.0 / rate_limit if rate_limit > 0 else 0

    def _check_rate_limit(self) -> bool:
        """
        Check if we can send a message (rate limiting).

        Returns:
            True if we can send, False if rate limited.
        """
        if self.rate_limit <= 0:
            return True

        current_time = time.time()
        elapsed = current_time - self._last_send_time

        if elapsed >= self._min_interval:
            self._last_send_time = current_time
            return True

        logger.warning(
            f"[{self.name}] Rate limited: need to wait {self._min_interval - elapsed:.2f}s"
        )
        return False

    def _format_severity_emoji(self, severity: str) -> str:
        """
        Get emoji for severity level.

        Args:
            severity: Severity level string

        Returns:
            Emoji string for the severity
        """
        emoji_map = {
            "critical": "🔴",
            "high": "🟠",
            "medium": "🟡",
            "low": "🟢",
            "info": "🔵",
        }
        return emoji_map.get(severity.lower(), "🔵")

    def format_message(self, alert: AlertEvent) -> AlertMessage:
        """
        Format an alert event into a channel-specific message.

        Args:
            alert: The alert event to format

        Returns:
            Formatted AlertMessage ready for sending
        """
        emoji = self._format_severity_emoji(
            alert.severity.value if isinstance(alert.severity, SeverityLevel) else alert.severity
        )

        return AlertMessage(
            title=f"{emoji} {alert.title}",
            body=alert.message,
            severity=alert.severity.value
            if isinstance(alert.severity, SeverityLevel)
            else alert.severity,
            timestamp=alert.metadata.get("timestamp", ""),
            source=alert.source,
            metadata=alert.metadata,
        )

    @abstractmethod
    def _format_message_impl(self, alert: AlertEvent) -> Any:
        """
        Format the alert into channel-specific format.

        Override this in subclasses to customize message formatting.

        Args:
            alert: The alert event

        Returns:
            Channel-specific formatted message
        """
        pass

    @abstractmethod
    def _send_impl(self, formatted_message: Any) -> bool:
        """
        Send the formatted message.

        Override this in subclasses to implement the actual sending logic.

        Args:
            formatted_message: Output from _format_message_impl

        Returns:
            True if sent successfully, False otherwise
        """
        pass

    def send(self, alert: AlertEvent) -> bool:
        """
        Send an alert to this channel.

        Main entry point for sending alerts. Handles rate limiting,
        error catching, and logging.

        Args:
            alert: The alert event to send

        Returns:
            True if sent successfully, False otherwise
        """
        if not self.enabled:
            logger.debug(f"[{self.name}] Channel is disabled, skipping")
            return False

        if not self._check_rate_limit():
            return False

        try:
            # Format the message
            formatted = self._format_message_impl(alert)

            # Send it
            result = self._send_impl(formatted)

            if result:
                logger.info(f"[{self.name}] Alert sent successfully: {alert.title[:50]}...")
            else:
                logger.warning(f"[{self.name}] Alert send returned False")

            return result

        except Exception as e:
            logger.error(f"[{self.name}] Error sending alert: {e}")
            return False

    def test(self, test_message: str = "Test notification") -> bool:
        """
        Test if the channel is working.

        Args:
            test_message: Message to send for testing

        Returns:
            True if test succeeded, False otherwise
        """
        # Create a test alert
        test_alert = AlertEvent(
            title="Test Alert",
            message=test_message,
            severity=SeverityLevel.INFO,
            source="Alerting Service Test",
        )

        return self.send(test_alert)
