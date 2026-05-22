import uuid
from datetime import datetime
from typing import Any

from ueba_service.db.models import DataEvent
from ueba_service.ingestion.consumer import BaseEventConsumer


class DataEventConsumer(BaseEventConsumer):
    STREAM_KEY = "stream:data"

    async def validate(self, payload: Any) -> None:
        if not payload.user_id:
            raise ValueError("user_id is required")
        if not payload.operation:
            raise ValueError("operation is required")

    async def enrich(self, payload: Any) -> Any:
        return payload

    async def to_orm(self, payload: Any) -> DataEvent:
        return DataEvent(
            id=uuid.uuid4(),
            timestamp=payload.timestamp or datetime.utcnow(),
            user_id=payload.user_id,
            resource_path=payload.resource_path,
            resource_type=payload.resource_type,
            operation=payload.operation,
            bytes_read=payload.bytes_read,
            bytes_written=payload.bytes_written,
            is_sensitive=1 if payload.is_sensitive else 0,
            classification_label=payload.classification_label,
            app_name=payload.app_name,
            raw_event=payload.raw_event,
        )
