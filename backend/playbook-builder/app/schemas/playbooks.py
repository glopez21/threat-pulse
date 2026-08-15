from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class PlaybookCreate(BaseModel):
    name: str
    description: str = ""
    version: str = "1.0.0"
    trigger_type: str = "manual"
    trigger_conditions: dict[str, Any] = {}
    variables: dict[str, Any] = {}
    tags: list[str] = []
    created_by: str = "system"


class PlaybookUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    version: str | None = None
    trigger_type: str | None = None
    trigger_conditions: dict[str, Any] | None = None
    variables: dict[str, Any] | None = None
    tags: list[str] | None = None
    enabled: bool | None = None


class PlaybookResponse(BaseModel):
    id: int
    name: str
    description: str
    version: str
    trigger_type: str
    trigger_conditions: dict[str, Any]
    variables: dict[str, Any]
    tags: list[Any]
    enabled: bool
    created_by: str
    created_at: datetime | None = None
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class PlaybookStepCreate(BaseModel):
    step_order: int
    name: str
    description: str = ""
    action: str
    parameters: dict[str, Any] = {}
    conditions: dict[str, Any] = {}
    on_success: str | None = None
    on_failure: str | None = None
    auto_approve: bool = True
    timeout_seconds: int = 300


class PlaybookStepResponse(BaseModel):
    id: int
    playbook_id: int
    step_order: int
    name: str
    description: str
    action: str
    parameters: dict[str, Any]
    conditions: dict[str, Any]
    on_success: str | None = None
    on_failure: str | None = None
    auto_approve: bool
    timeout_seconds: int

    model_config = ConfigDict(from_attributes=True)
