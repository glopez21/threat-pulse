from pydantic import BaseModel, Field, EmailStr, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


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
    description: Optional[str] = None
    severity: str = Field(..., pattern="^(critical|high|medium|low)$")
    category: Optional[str] = None
    source: Optional[str] = None
    ttp_ids: Optional[List[str]] = None
    indicators: Optional[Dict[str, Any]] = None


class IncidentCreate(IncidentBase):
    pass


class IncidentResponse(IncidentBase):
    id: int
    status: str
    assigned_to: Optional[int]
    created_by: Optional[int]
    resolved_at: Optional[datetime]
    created_at: datetime
    updated_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class IncidentStats(BaseModel):
    total: int
    open: int
    in_progress: int
    resolved: int
    by_severity: Dict[str, int]


class PlaybookBase(BaseModel):
    name: str
    description: Optional[str] = None
    playbook_type: str
    steps: List[Dict[str, Any]]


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
    results: Optional[Dict[str, Any]]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class EvidenceBase(BaseModel):
    evidence_type: str
    filename: Optional[str] = None
    file_path: Optional[str] = None
    file_hash: Optional[str] = None
    description: Optional[str] = None
    tags: Optional[List[str]] = None


class EvidenceResponse(EvidenceBase):
    id: int
    incident_id: int
    collected_by: Optional[int]
    chain_of_custody: Optional[Dict[str, Any]]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class TimelineEntryBase(BaseModel):
    entry_type: str
    title: str
    description: Optional[str] = None
    metadata: Optional[Dict[str, Any]] = None


class TimelineEntryCreate(TimelineEntryBase):
    pass


class TimelineEntryResponse(TimelineEntryBase):
    id: int
    incident_id: int
    created_by: Optional[int]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ResponseActionBase(BaseModel):
    action_type: str
    target: Optional[str] = None
    parameters: Optional[Dict[str, Any]] = None


class ResponseActionResponse(ResponseActionBase):
    id: int
    incident_id: int
    status: str
    result: Optional[str]
    executed_by: Optional[int]
    executed_at: Optional[datetime]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
