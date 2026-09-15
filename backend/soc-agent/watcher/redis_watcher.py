import asyncio
import json
import logging

import redis.asyncio as redis
from agent.loop import run_agent_stream
from agent.prompt import PromptBuilder
from tools.registry import create_default_registry

from config import settings

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


class AlertWatcher:
    def __init__(self):
        self._redis: redis.Redis | None = None
        self._pubsub: redis.client.PubSub | None = None
        self._task: asyncio.Task | None = None
        self._registry = create_default_registry()
        self._prompt_builder = PromptBuilder(self._registry)
        self._rate_limit_semaphore = asyncio.Semaphore(5)

    async def start(self):
        self._redis = redis.from_url(settings.redis_url, decode_responses=True)
        self._pubsub = self._redis.pubsub()
        await self._pubsub.subscribe(settings.redis_channel_siem_events)
        self._task = asyncio.create_task(self._consume())
        logger.info(f"AlertWatcher subscribed to {settings.redis_channel_siem_events}")

    async def stop(self):
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
        if self._pubsub:
            await self._pubsub.unsubscribe()
        if self._redis:
            await self._redis.close()
        logger.info("AlertWatcher stopped")

    async def _consume(self):
        try:
            async for message in self._pubsub.listen():
                if message["type"] != "message":
                    continue
                try:
                    data = json.loads(message["data"])
                except json.JSONDecodeError:
                    logger.warning(f"Invalid JSON in Redis message: {message['data']}")
                    continue
                severity = (data.get("severity") or data.get("level") or "info").lower()
                if SEVERITY_ORDER.get(severity, 0) < SEVERITY_ORDER["medium"]:
                    continue
                alert_id = data.get("alert_id") or data.get("id", "unknown")
                logger.info(f"Processing alert {alert_id} with severity {severity}")
                asyncio.create_task(self._process_alert(alert_id, data))
        except asyncio.CancelledError:
            pass
        except Exception as e:
            logger.exception(f"Error in AlertWatcher consumer: {e}")

    async def _process_alert(self, alert_id: str, alert_data: dict):
        async with self._rate_limit_semaphore:
            try:
                async for event in run_agent_stream(
                    alert_data=alert_data,
                    alert_id=alert_id,
                    registry=self._registry,
                    prompt_builder=self._prompt_builder,
                ):
                    event_type = event.get("type", "")
                    if event_type == "error":
                        logger.error(f"Agent error for {alert_id}: {event.get('message')}")
                    elif event_type == "conclusion":
                        logger.info(f"Agent conclusion for {alert_id}: {event.get('conclusion')}")
            except Exception as e:
                logger.exception(f"Agent loop failed for alert {alert_id}: {e}")


alert_watcher = AlertWatcher()
