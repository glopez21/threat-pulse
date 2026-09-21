"""Side-bus bridge: mirror the Redis spine into normalized Kafka topics.

Two independent loops:
  * ``_feed``   - subscribes to the spine channels and publishes normalized
                  events topic-per-source with ack'd Kafka writes.
  * ``_lens``   - consumes the topics back (earliest) to measure delivered
                  coverage versus what the spine produced.

Both loops self-heal (reconnect + backoff) so a Kafka or Redis outage never
crashes the lane or the spine it mirrors.
"""

from __future__ import annotations

import asyncio
import json
import logging

from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

from app.core.config import Settings
from app.services.coverage import Coverage
from app.services.normalizer import normalize, topic_for

logger = logging.getLogger(__name__)


class SideBus:
    def __init__(self, ow_settings: Settings, coverage: Coverage) -> None:
        self.settings = ow_settings
        self.coverage = coverage
        self.redis_ok = False
        self.kafka_ok = False
        self._redis = None
        self._producer: AIOKafkaProducer | None = None
        self._consumer: AIOKafkaConsumer | None = None
        self._tasks: list[asyncio.Task] = []

    async def start(self) -> None:
        self._tasks = [
            asyncio.create_task(self._feed(), name="sidebus-feed"),
            asyncio.create_task(self._lens(), name="sidebus-lens"),
        ]
        logger.info(
            "Side-bus started: channels=%s prefix=%s broker=%s",
            self.settings.CHANNELS,
            self.settings.TOPIC_PREFIX,
            self.settings.KAFKA_BROKER,
        )

    async def stop(self) -> None:
        for task in self._tasks:
            task.cancel()
        for task in self._tasks:
            try:
                await task
            except (asyncio.CancelledError, Exception):
                pass
        self._tasks.clear()
        if self._consumer is not None:
            await self._consumer.stop()
            self._consumer = None
        if self._producer is not None:
            await self._producer.stop()
            self._producer = None
        if self._redis is not None:
            await self._redis.aclose()
            self._redis = None

    async def _feed(self) -> None:
        while True:
            try:
                await self._run_feed()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - lane must never die
                self.redis_ok = False
                self.coverage.record_error()
                logger.error(
                    "feed disconnected, retrying in %.0fs: %s",
                    self.settings.RECONNECT_DELAY_SECONDS,
                    exc,
                )
                self._redis = None
                await asyncio.sleep(self.settings.RECONNECT_DELAY_SECONDS)

    async def _run_feed(self) -> None:
        import redis.asyncio as aioredis

        self._redis = aioredis.from_url(
            self.settings.REDIS_URL, encoding="utf-8", decode_responses=True
        )
        await self._redis.ping()
        pubsub = self._redis.pubsub()
        await pubsub.subscribe(*self.settings.CHANNELS)
        self.redis_ok = True
        logger.info("subscribed to Redis spine channels: %s", ", ".join(self.settings.CHANNELS))

        while True:
            message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
            if not message:
                continue
            channel = message.get("channel")
            data = message.get("data")
            if channel is None or data is None:
                continue
            await self._publish(channel, data)

    async def _publish(self, channel: str, data) -> None:
        try:
            await self._ensure_producer()
            event = normalize(channel, data, self.settings.TOPIC_PREFIX)
            topic = topic_for(channel, self.settings.TOPIC_PREFIX)
            key = str(event["entity"] or event["kind"]).encode("utf-8", errors="replace")
            value = json.dumps(event, default=str).encode("utf-8")
            await self._producer.send_and_wait(topic, value=value, key=key)
        except Exception as exc:  # noqa: BLE001 - publish failure must not kill the feed
            self.kafka_ok = False
            self.coverage.record_error()
            if self._producer is not None:
                try:
                    await self._producer.stop()
                except Exception:
                    pass
            self._producer = None
            logger.error("publish failed (retrying next message): %s", exc)
            return
        self.coverage.record_produced(topic=topic, event=event)
        self.kafka_ok = True
        self.redis_ok = True

    async def _ensure_producer(self) -> None:
        if self._producer is None:
            producer = AIOKafkaProducer(
                bootstrap_servers=self.settings.KAFKA_BROKER,
                acks="all",
                enable_idempotence=True,
                retry_backoff_ms=200,
                request_timeout_ms=20_000,
            )
            await producer.start()
            self._producer = producer

    async def _lens(self) -> None:
        while True:
            try:
                await self._run_lens()
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # noqa: BLE001 - lane must never die
                self.kafka_ok = False
                self.coverage.record_error()
                logger.error(
                    "lens disconnected, retrying in %.0fs: %s",
                    self.settings.RECONNECT_DELAY_SECONDS,
                    exc,
                )
                self._consumer = None
                await asyncio.sleep(self.settings.RECONNECT_DELAY_SECONDS)

    async def _run_lens(self) -> None:
        topics = [
            topic_for(channel, self.settings.TOPIC_PREFIX) for channel in self.settings.CHANNELS
        ]
        consumer = AIOKafkaConsumer(
            *topics,
            bootstrap_servers=self.settings.KAFKA_BROKER,
            group_id=self.settings.CONSUMER_GROUP,
            auto_offset_reset="earliest",
            enable_auto_commit=True,
        )
        await consumer.start()
        self._consumer = consumer
        self.kafka_ok = True

        while True:
            batch = await consumer.getmany(timeout_ms=1000, max_records=500)
            if not batch:
                continue
            for _topic_partition, records in batch.items():
                for record in records:
                    self.coverage.record_consumed(record.topic)
            await consumer.commit()
            self.kafka_ok = True
