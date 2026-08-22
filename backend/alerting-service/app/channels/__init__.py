"""
Channel registry and factory.

Manages all notification channel instances and provides routing logic.
"""

import logging
from typing import Dict, Optional, List, Any
from enum import Enum

from app.channels.base import BaseChannel
from app.channels.email import EmailChannel
from app.channels.slack import SlackChannel
from app.channels.discord import DiscordChannel
from app.channels.telegram import TelegramChannel
from app.channels.pagerduty import PagerDutyChannel
from app.channels.webhook import WebhookChannel
from app.schemas.alerts import AlertEvent, SeverityLevel, ChannelType


logger = logging.getLogger(__name__)


class ChannelRegistry:
    """
    Registry for managing notification channels.

    Provides:
    - Channel instantiation from configuration
    - Channel lookup by name
    - Severity-based routing

    Usage:
        registry = ChannelRegistry()
        registry.register_channel("email", EmailChannel(config))
        channel = registry.get_channel("email")
    """

    def __init__(self):
        """Initialize the channel registry."""
        self._channels: Dict[str, BaseChannel] = {}

    def register_channel(self, name: str, channel: BaseChannel) -> None:
        """
        Register a channel instance.

        Args:
            name: Unique identifier for the channel
            channel: Channel instance to register
        """
        self._channels[name] = channel
        logger.info(f"Registered channel: {name}")

    def get_channel(self, name: str) -> Optional[BaseChannel]:
        """
        Get a channel by name.

        Args:
            name: Channel name

        Returns:
            Channel instance or None if not found
        """
        return self._channels.get(name)

    def get_all_channels(self) -> Dict[str, BaseChannel]:
        """
        Get all registered channels.

        Returns:
            Dictionary of channel name to channel instance
        """
        return self._channels.copy()

    def remove_channel(self, name: str) -> bool:
        """
        Remove a channel from the registry.

        Args:
            name: Channel name to remove

        Returns:
            True if channel was removed, False if not found
        """
        if name in self._channels:
            del self._channels[name]
            logger.info(f"Removed channel: {name}")
            return True
        return False

    def get_enabled_channels(self) -> Dict[str, BaseChannel]:
        """
        Get all enabled channels.

        Returns:
            Dictionary of enabled channels
        """
        return {name: channel for name, channel in self._channels.items() if channel.enabled}

    def get_channels_by_severity(self, severity: SeverityLevel) -> List[BaseChannel]:
        """
        Get channels configured for a specific severity level.

        Args:
            severity: Minimum severity level

        Returns:
            List of channels that should receive this severity
        """
        # Severity order for comparison
        severity_order = {
            SeverityLevel.INFO: 0,
            SeverityLevel.LOW: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.HIGH: 3,
            SeverityLevel.CRITICAL: 4,
        }

        min_level = severity_order.get(severity, 0)
        result = []

        for channel in self._channels.values():
            if not channel.enabled:
                continue

            # Get channel's configured minimum severity
            channel_min = channel.config.get("severity_min", "low")
            channel_min_level = severity_order.get(SeverityLevel(channel_min), 1)

            # Include if channel's min severity is at or below current severity
            if channel_min_level <= min_level:
                result.append(channel)

        return result


def create_channel_from_config(channel_type: str, config: Dict[str, Any]) -> Optional[BaseChannel]:
    """
    Factory function to create a channel from configuration.

    Args:
        channel_type: Type of channel (email, slack, discord, telegram, pagerduty)
        config: Channel configuration dictionary

    Returns:
        Channel instance or None if type is unknown
    """
    channel_classes = {
        "email": EmailChannel,
        "slack": SlackChannel,
        "discord": DiscordChannel,
        "telegram": TelegramChannel,
        "pagerduty": PagerDutyChannel,
        "webhook": WebhookChannel,
    }

    channel_class = channel_classes.get(channel_type.lower())

    if not channel_class:
        logger.warning(f"Unknown channel type: {channel_type}")
        return None

    return channel_class(
        config=config.get("config", {}),
        enabled=config.get("enabled", True),
        rate_limit=config.get("rate_limit", 60),
    )


# Global channel registry instance
channel_registry = ChannelRegistry()
