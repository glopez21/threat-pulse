import json
from abc import ABC, abstractmethod
from datetime import datetime
from typing import Any, Dict, Optional
from uuid import UUID

import redis.asyncio as aioredis
from sqlalchemy.ext.asyncio import AsyncSession

from ueba_service.alerting.publisher import redis_client
from ueba_service.config import settings


class BaseEventConsumer(ABC):
    STREAM_KEY: str = ""

    @abstractmethod
    async def validate(self, payload: Any) -> None:
        ...

    @abstractmethod
    async def enrich(self, payload: Any) -> Any:
        ...

    @abstractmethod
    async def to_orm(self, payload: Any) -> Any:
        ...

    async def publish_to_stream(self, event_data: Dict[str, Any]) -> None:
        if redis_client is None:
            return
        await redis_client.xadd(self.STREAM_KEY, event_data, maxlen=10000)

    async def handle(self, payload: Any, db: AsyncSession) -> UUID:
        await self.validate(payload)
        enriched = await self.enrich(payload)
        orm_obj = await self.to_orm(enriched)
        db.add(orm_obj)
        await db.flush()

        await self.publish_to_stream(
            {
                "event_id": str(orm_obj.id),
                "type": self.STREAM_KEY,
                "timestamp": datetime.utcnow().isoformat(),
                "payload": json.dumps(enriched.model_dump() if hasattr(enriched, "model_dump") else enriched, default=str),
            }
        )

        return orm_obj.id
