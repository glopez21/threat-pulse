"""
Redis subscriber for alert events.

Listens to Redis pub/sub channels for incoming alerts from other ThreatPulse services.
"""

import asyncio
import json
import logging
from typing import Optional

import redis.asyncio as redis

from app.config import settings
from app.schemas.alerts import AlertEvent, SeverityLevel
from app.services.alert_router import alert_router


logger = logging.getLogger(__name__)


class AlertSubscriber:
    """
    Redis pub/sub subscriber for alert events.

    Listens to configured Redis channels and routes received
    alerts through the alert router.

    Channels listened:
    - alert:new - New alerts from SIEM
    - correlation:alerts - Correlation engine alerts
    - threatintel:hits - Threat intelligence hits
    """

    def __init__(self):
        """Initialize the subscriber."""
        self.redis_client: Optional[redis.Redis] = None
        self.pubsub: Optional[redis.client.PubSub] = None
        self._running = False
        self._task: Optional[asyncio.Task] = None

    async def connect(self) -> None:
        """
        Connect to Redis.

        Should be called on startup.
        """
        try:
            self.redis_client = redis.from_url(
                settings.redis_url, encoding="utf-8", decode_responses=True
            )
            await self.redis_client.ping()
            logger.info("Connected to Redis for alert subscription")
        except Exception as e:
            logger.error(f"Failed to connect to Redis: {e}")
            raise

    async def disconnect(self) -> None:
        """
        Disconnect from Redis.

        Should be called on shutdown.
        """
        self._running = False

        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        if self.pubsub:
            await self.pubsub.close()

        if self.redis_client:
            await self.redis_client.close()

        logger.info("Disconnected from Redis")

    async def _parse_alert(self, data: dict) -> Optional[AlertEvent]:
        """
        Parse raw alert data into an AlertEvent.

        Args:
            data: Raw alert dictionary

        Returns:
            AlertEvent or None if parsing failed
        """
        try:
            # Extract severity (handle both string and enum)
            severity = data.get("severity", "medium")
            if isinstance(severity, str):
                severity = SeverityLevel(severity.lower())

            return AlertEvent(
                title=data.get("title", "Untitled Alert"),
                message=data.get("message", ""),
                severity=severity,
                source=data.get("source", "unknown"),
                source_ip=data.get("source_ip"),
                user=data.get("user"),
                metadata=data.get("metadata", {}),
                alert_id=data.get("id") or data.get("alert_id"),
                correlation_id=data.get("correlation_id"),
                mitre_techniques=data.get("mitre_techniques"),
                kill_chain_stage=data.get("kill_chain_stage"),
                event_count=data.get("event_count"),
            )
        except Exception as e:
            logger.error(f"Error parsing alert: {e}")
            return None

    async def _handle_message(self, channel: str, message: str) -> None:
        """
        Handle a received message from a channel.

        Args:
            channel: Redis channel name
            message: Message payload (JSON string)
        """
        try:
            # Parse the message
            data = json.loads(message)

            # Parse into AlertEvent
            alert = await self._parse_alert(data)

            if not alert:
                logger.warning(f"Failed to parse alert from {channel}")
                return

            # Log the source channel
            logger.info(
                f"Received alert from {channel}: {alert.title[:50]}... ({alert.severity.value})"
            )

            # Route the alert
            results = await alert_router.route_alert(alert)

            # Log results
            successful = [name for name, success in results.items() if success]
            failed = [name for name, success in results.items() if not success]

            if successful:
                logger.info(f"Alert sent via: {', '.join(successful)}")
            if failed:
                logger.warning(f"Alert failed via: {', '.join(failed)}")

        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in message from {channel}: {e}")
        except Exception as e:
            logger.error(f"Error handling message from {channel}: {e}")

    async def _subscribe(self) -> None:
        """
        Subscribe to Redis channels and listen for messages.
        """
        channels = [
            settings.redis_channel_alerts,
            settings.redis_channel_correlation,
            settings.redis_channel_threatintel,
        ]

        self.pubsub = self.redis_client.pubsub()

        # Subscribe to channels
        await self.pubsub.subscribe(*channels)

        logger.info(f"Subscribed to channels: {', '.join(channels)}")

        # Listen for messages
        self._running = True

        while self._running:
            try:
                message = await self.pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)

                if message:
                    channel = message.get("channel")
                    data = message.get("data")

                    if channel and data:
                        await self._handle_message(channel, data)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in subscribe loop: {e}")
                await asyncio.sleep(1)

    async def start(self) -> None:
        """
        Start the subscriber in the background.

        Creates a background task that listens for messages.
        """
        if self._task and not self._task.done():
            logger.warning("Subscriber already running")
            return

        await self.connect()
        self._task = asyncio.create_task(self._subscribe())
        logger.info("Alert subscriber started")

    async def stop(self) -> None:
        """
        Stop the subscriber.
        """
        await self.disconnect()
        logger.info("Alert subscriber stopped")


# Global subscriber instance
alert_subscriber = AlertSubscriber()
