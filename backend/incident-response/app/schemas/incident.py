from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class AnalystBase(BaseModel):
    username: str
    email: EmailStr
    role: str = "analyst"


class AnalystCreate(AnalystBase):
    password: str


class AnalystResponse(AnalystBase):
    id: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IncidentBase(BaseModel):
    title: str
    description: str | None = None
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    category: str | None = None
    source: str | None = None
    ttp_ids: list[str] | None = None
    indicators: dict[str, Any] | None = None


class IncidentCreate(IncidentBase):
    pass


class IncidentResponse(IncidentBase):
    id: int
    status: str
    assigned_to: int | None
    created_by: int | None
    resolved_at: datetime | None
    created_at: datetime
    updated_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class IncidentStats(BaseModel):
    total: int
    open: int
    in_progress: int
    resolved: int
    by_severity: dict[str, int]


class PlaybookBase(BaseModel):
    name: str
    description: str | None = None
    playbook_type: str
    steps: list[dict[str, Any]]


class PlaybookCreate(PlaybookBase):
    pass


class PlaybookResponse(PlaybookBase):
    id: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class PlaybookExecutionResponse(BaseModel):
    id: int
    incident_id: int
    playbook_id: int
    status: str
    current_step: int
    results: dict[str, Any] | None
    started_at: datetime | None
    completed_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class EvidenceBase(BaseModel):
    evidence_type: str
    filename: str | None = None
    file_path: str | None = None
    file_hash: str | None = None
    description: str | None = None
    tags: list[str] | None = None


class EvidenceResponse(EvidenceBase):
    id: int
    incident_id: int
    collected_by: int | None
    chain_of_custody: dict[str, Any] | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class TimelineEntryBase(BaseModel):
    entry_type: str
    title: str
    description: str | None = None
    metadata: dict[str, Any] | None = None


class TimelineEntryCreate(TimelineEntryBase):
    pass


class TimelineEntryResponse(TimelineEntryBase):
    id: int
    incident_id: int
    created_by: int | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ResponseActionBase(BaseModel):
    action_type: str
    target: str | None = None
    parameters: dict[str, Any] | None = None


class ResponseActionResponse(ResponseActionBase):
    id: int
    incident_id: int
    status: str
    result: str | None
    executed_by: int | None
    executed_at: datetime | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
