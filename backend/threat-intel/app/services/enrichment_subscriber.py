import asyncio
import json
import logging
from typing import Optional

import redis.asyncio as redis

from app.core.config import settings
from app.core.database import async_session_factory
from app.core.correlator import ThreatIntelligenceCorrelator
from app.models.threat import ThreatLookup
from app.services.ioc_extractor import extract_iocs_from_event

logger = logging.getLogger(__name__)


class EnrichmentSubscriber:
    def __init__(self):
        self.redis_client: Optional[redis.Redis] = None
        self.pubsub: Optional[redis.client.PubSub] = None
        self._running = False
        self._task: Optional[asyncio.Task] = None

    async def connect(self) -> None:
        try:
            self.redis_client = redis.from_url(
                settings.redis_url, encoding="utf-8", decode_responses=True
            )
            await self.redis_client.ping()
            logger.info("Connected to Redis for enrichment subscription")
        except Exception as e:
            logger.error(f"Failed to connect to Redis: {e}")

    async def disconnect(self) -> None:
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

    async def _enrich_and_store(
        self, ioc_value: str, ioc_type: str, event_id: Optional[int] = None
    ) -> None:
        try:
            api_keys = {
                "virustotal": settings.vt_api_key,
                "abuseipdb": settings.abuseipdb_api_key,
                "misp": settings.misp_api_key,
                "otx": settings.otx_api_key,
                "threatfox": settings.threatfox_api_key,
                "hybrid_analysis": settings.hybrid_analysis_api_key,
                "ipinfo": settings.ipinfo_api_key,
            }

            async with ThreatIntelligenceCorrelator(api_keys=api_keys) as correlator:
                result = await correlator.enrich(ioc_value, ioc_type)

            async with async_session_factory() as db:
                lookup = ThreatLookup(
                    observable=result.observable,
                    observable_type=result.observable_type,
                    malicious=result.malicious,
                    confidence=result.confidence,
                    sources=result.sources,
                    threat_names=result.threat_names,
                    raw_data=result.raw_data,
                )
                db.add(lookup)
                await db.commit()

            if result.malicious and self.redis_client:
                hit = {
                    "observable": result.observable,
                    "observable_type": result.observable_type,
                    "malicious": result.malicious,
                    "confidence": result.confidence,
                    "sources": result.sources,
                    "threat_names": result.threat_names,
                    "recommendations": result.recommendations,
                    "event_id": event_id,
                }
                await self.redis_client.publish(
                    settings.redis_channel_threatintel_hits,
                    json.dumps(hit),
                )
                logger.info(
                    "Published threat hit for %s (%s - %s)",
                    result.observable,
                    result.confidence,
                    result.observable_type,
                )

        except Exception as e:
            logger.error("Error enriching %s: %s", ioc_value, e)

    async def _handle_siem_event(self, message: str) -> None:
        try:
            event = json.loads(message)

            event_id = event.get("id")
            iocs = extract_iocs_from_event(event)

            if not iocs:
                return

            logger.info("Extracted %d IOCs from event %s", len(iocs), event_id)

            tasks = []
            for ioc in iocs:
                tasks.append(
                    self._enrich_and_store(ioc.value, ioc.ioc_type, event_id)
                )

            await asyncio.gather(*tasks, return_exceptions=True)

        except json.JSONDecodeError as e:
            logger.error("Invalid JSON in siem:events message: %s", e)
        except Exception as e:
            logger.error("Error handling siem event: %s", e)

    async def _subscribe(self) -> None:
        channels = [settings.redis_channel_siem_events]

        self.pubsub = self.redis_client.pubsub()
        await self.pubsub.subscribe(*channels)
        logger.info("Subscribed to channel: %s", settings.redis_channel_siem_events)

        self._running = True
        while self._running:
            try:
                msg = await self.pubsub.get_message(
                    ignore_subscribe_messages=True, timeout=1.0
                )
                if msg:
                    channel = msg.get("channel")
                    data = msg.get("data")
                    if channel and data:
                        await self._handle_siem_event(data)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Error in subscribe loop: %s", e)
                await asyncio.sleep(1)

    async def start(self) -> None:
        if self._task and not self._task.done():
            logger.warning("Enrichment subscriber already running")
            return

        await self.connect()
        self._task = asyncio.create_task(self._subscribe())
        logger.info("Enrichment subscriber started")

    async def stop(self) -> None:
        await self.disconnect()
        logger.info("Enrichment subscriber stopped")


enrichment_subscriber = EnrichmentSubscriber()
