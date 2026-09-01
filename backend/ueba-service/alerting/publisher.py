import json
from datetime import datetime, timezone
from typing import Optional

import redis.asyncio as aioredis

from config import settings

redis_client: Optional[aioredis.Redis] = None


async def init_redis():
    global redis_client
    redis_client = await aioredis.from_url(settings.REDIS_URL, decode_responses=True)


async def close_redis():
    global redis_client
    if redis_client:
        await redis_client.close()


class AlertPublisher:
    CHANNEL = "ueba:alerts"

    @staticmethod
    async def publish(
        user_id: str,
        score: float,
        severity: str,
        title: str,
        detail: str = "",
        evidence: Optional[list] = None,
        recommended_action: str = "",
        rule_name: str = "",
        axis: str = "",
        source_ip: Optional[str] = None,
    ) -> None:
        if redis_client is None:
            return
        alert = {
            "user_id": user_id,
            "score": score,
            "severity": severity,
            "title": title,
            "detail": detail,
            "evidence": evidence or [],
            "recommended_action": recommended_action,
            "rule_name": rule_name,
            "axis": axis,
            "source_ip": source_ip,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
        await redis_client.publish(AlertPublisher.CHANNEL, json.dumps(alert, default=str))
