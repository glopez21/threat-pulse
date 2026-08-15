from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class HuntSessionCreate(BaseModel):
    name: str
    description: str = ""
    hunt_type: str = "sigma"
    parameters: dict[str, Any] = {}
    created_by: str = "system"


class HuntSessionResponse(BaseModel):
    id: int
    name: str
    description: str
    status: str
    hunt_type: str
    parameters: dict[str, Any]
    result_summary: dict[str, Any]
    created_by: str
    started_at: datetime | None = None
    completed_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class HuntResultResponse(BaseModel):
    id: int
    hunt_id: int
    rule_name: str
    rule_type: str
    event_count: int
    findings: list[Any]
    created_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
