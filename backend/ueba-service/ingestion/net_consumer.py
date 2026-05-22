import uuid
from datetime import datetime
from typing import Any

from ueba_service.db.models import NetEvent
from ueba_service.ingestion.consumer import BaseEventConsumer


class NetEventConsumer(BaseEventConsumer):
    STREAM_KEY = "stream:net"

    async def validate(self, payload: Any) -> None:
        if not payload.host_id:
            raise ValueError("host_id is required")

    async def enrich(self, payload: Any) -> Any:
        return payload

    async def to_orm(self, payload: Any) -> NetEvent:
        return NetEvent(
            id=uuid.uuid4(),
            timestamp=payload.timestamp or datetime.utcnow(),
            host_id=payload.host_id,
            src_ip=payload.src_ip,
            dst_ip=payload.dst_ip,
            dst_port=payload.dst_port,
            protocol=payload.protocol,
            bytes_sent=payload.bytes_sent,
            bytes_received=payload.bytes_received,
            duration_sec=payload.duration_sec,
            dns_query=payload.dns_query,
            conn_state=payload.conn_state,
            raw_event=payload.raw_event,
        )
