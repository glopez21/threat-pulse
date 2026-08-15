from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, ConfigDict


class TriageRequest(BaseModel):
    alert_id: str = Field(..., description="ID of the alert to investigate")
    alert_data: dict = Field(default_factory=dict, description="Raw alert payload")


class TriageResponse(BaseModel):
    session_id: str
    status: str
    message: str


class ApprovalRequest(BaseModel):
    session_id: str
    action_id: int
    approved: bool
    decision_by: Optional[str] = None


class SessionTurn(BaseModel):
    turn_number: int
    thought: Optional[str] = None
    action: Optional[str] = None
    action_input: Optional[dict] = None
    observation: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SessionResponse(BaseModel):
    session_id: str
    alert_id: Optional[str] = None
    status: str
    conclusion: Optional[str] = None
    turn_count: int
    turns: list[SessionTurn] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)
