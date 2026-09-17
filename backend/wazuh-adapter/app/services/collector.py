"""Background poll loop: pull Wazuh indexer alerts and bridge them into
ThreatPulse via the alert:new Redis channel."""

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import cast

import redis.asyncio as redis

from app.core.config import settings
from app.metrics import (
    WAZUH_ALERTS_PUBLISHED,
    WAZUH_INDEXER_ERRORS,
    WAZUH_POLLS_TOTAL,
)
from app.services.indexer_client import indexer
from app.services.mapper import aggregate_hits, build_alert

logger = logging.getLogger(__name__)


class Collector:
    def __init__(self):
        self._redis: redis.Redis | None = None
        self._task: asyncio.Task | None = None

    async def _ensure_redis(self) -> redis.Redis:
        if self._redis is None:
            self._redis = redis.from_url(settings.REDIS_URL, decode_responses=True)
        return self._redis

    async def _cursor(self, r: redis.Redis) -> str:
        cur = await r.get(settings.CURSOR_KEY)
        if cur:
            return cast(str, cur)
        fallback = (
            datetime.now(UTC) - timedelta(seconds=settings.LOOKBACK_START_SECONDS)
        ).isoformat()
        return fallback

    async def poll_once(self) -> int:
        """One collection pass. Returns number of alerts published."""
        r = await self._ensure_redis()
        since = await self._cursor(r)
        try:
            hits = await indexer.alerts_since(since)
        except Exception:
            WAZUH_INDEXER_ERRORS.inc()
            logger.exception("indexer query failed; cursor unchanged (next poll retries)")
            return 0

        now = datetime.now(UTC).isoformat()
        published = 0
        if hits:
            groups = aggregate_hits(hits, min_level=settings.MIN_ALERT_LEVEL)
            for group in groups:
                payload = build_alert(group, window_seconds=settings.POLL_INTERVAL_SECONDS)
                try:
                    await r.publish(settings.ALERT_CHANNEL, json.dumps(payload))
                    WAZUH_ALERTS_PUBLISHED.labels(severity=payload["severity"]).inc()
                    published += 1
                except Exception:
                    logger.exception("failed to publish wazuh alert to %s", settings.ALERT_CHANNEL)
            logger.info(
                "wazuh poll: %d hits since %s -> %d alert(s) published (>=lvl %d)",
                len(hits),
                since,
                published,
                settings.MIN_ALERT_LEVEL,
            )

        # Advance cursor even if nothing published, so the window stays bounded.
        await r.set(settings.CURSOR_KEY, now)
        return published

    async def run(self):
        while True:
            WAZUH_POLLS_TOTAL.inc()
            try:
                await self.poll_once()
            except Exception:
                logger.exception("wazuh poll iteration failed")
            await asyncio.sleep(settings.POLL_INTERVAL_SECONDS)

    def start(self) -> "Collector":
        if self._task is None:
            self._task = asyncio.create_task(self.run(), name="wazuh-collector")
        return self

    async def stop(self):
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None
        if self._redis is not None:
            await self._redis.aclose()
            self._redis = None


collector = Collector()
