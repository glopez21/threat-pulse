from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class IRChecklistCreate(BaseModel):
    name: str
    incident_type: str = ""
    description: str = ""
    steps: list[dict[str, Any]] = []
    severity: str = "medium"


class IRChecklistResponse(BaseModel):
    id: int
    name: str
    incident_type: str
    description: str
    steps: list[Any]
    severity: str
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
