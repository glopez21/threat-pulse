from datetime import datetime
from typing import Any

from pydantic import BaseModel


class MITRECoverageResponse(BaseModel):
    technique_id: str
    technique_name: str
    tactic: str
    hunt_count: int
    last_hunted: datetime | None = None

    class Config:
        from_attributes = True


class MITREMatrixResponse(BaseModel):
    tactics: dict[str, list[dict[str, Any]]]
