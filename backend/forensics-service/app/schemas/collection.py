from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class CollectionTaskCreate(BaseModel):
    case_id: str
    target_host: str
    evidence_types: list[str] = [
        "memory_dump",
        "system_logs",
        "process_list",
        "network_connections",
    ]
    collector_type: str = "auto"
    parameters: dict[str, Any] = {}
    assigned_to: str = ""


class CollectionTaskResponse(BaseModel):
    id: int
    case_id: str
    target_host: str
    evidence_types: list[Any]
    status: str
    collector_type: str
    result_summary: dict[str, Any]
    assigned_to: str
    created_at: datetime | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class CollectionResult(BaseModel):
    task_id: int
    status: str
    collected_items: list[dict[str, Any]] = []
    errors: list[str] = []
    duration_seconds: float = 0.0
