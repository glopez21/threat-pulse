from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class MITRECoverageResponse(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    hunt_count: int
    last_hunted: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class MITREMatrixResponse(BaseModel):
    tactics: dict[str, list[dict[str, Any]]]
