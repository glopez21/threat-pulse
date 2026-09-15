from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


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
    decision_by: str | None = None


class SessionTurn(BaseModel):
    turn_number: int
    thought: str | None = None
    action: str | None = None
    action_input: dict | None = None
    observation: str | None = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SessionResponse(BaseModel):
    session_id: str
    alert_id: str | None = None
    status: str
    conclusion: str | None = None
    turn_count: int
    turns: list[SessionTurn] = []
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)
