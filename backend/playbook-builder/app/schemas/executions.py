from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class ExecutionResponse(BaseModel):
    id: int
    playbook_id: int
    status: str
    triggered_by: str
    current_step: str | None = None
    step_results: list[Any]
    error: str | None = None
    started_at: datetime | None = None
    completed_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)
