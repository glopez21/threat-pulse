import uuid
from datetime import datetime
from typing import Any

from ueba_service.db.models import ProcEvent
from ueba_service.ingestion.consumer import BaseEventConsumer


class ProcEventConsumer(BaseEventConsumer):
    STREAM_KEY = "stream:proc"

    async def validate(self, payload: Any) -> None:
        if not payload.host_id:
            raise ValueError("host_id is required")

    async def enrich(self, payload: Any) -> Any:
        return payload

    async def to_orm(self, payload: Any) -> ProcEvent:
        return ProcEvent(
            id=uuid.uuid4(),
            timestamp=payload.timestamp or datetime.utcnow(),
            host_id=payload.host_id,
            process_name=payload.process_name,
            process_path=payload.process_path,
            parent_process_name=payload.parent_process_name,
            parent_process_path=payload.parent_process_path,
            command_line=payload.command_line,
            user_id=payload.user_id,
            dll_loaded=payload.dll_loaded,
            script_content=payload.script_content,
            exit_code=payload.exit_code,
            raw_event=payload.raw_event,
        )
