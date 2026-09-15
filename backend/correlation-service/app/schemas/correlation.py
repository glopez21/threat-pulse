from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class CorrelationRuleBase(BaseModel):
    name: str
    description: str | None = None
    severity: str = "medium"
    correlation_type: str = "threshold"
    conditions: list[dict[str, Any]]
    time_window: int = 300
    threshold: int = 5
    required_fields: list[str] = Field(default_factory=list)
    auto_response: dict[str, Any] = Field(default_factory=dict)
    kill_chain_stage: str | None = None
    mitre_techniques: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class CorrelationRuleCreate(CorrelationRuleBase):
    pass


class CorrelationRuleUpdate(BaseModel):
    name: str | None = None
    description: str | None = None
    severity: str | None = None
    correlation_type: str | None = None
    conditions: list[dict[str, Any]] | None = None
    time_window: int | None = None
    threshold: int | None = None
    required_fields: list[str] | None = None
    auto_response: dict[str, Any] | None = None
    kill_chain_stage: str | None = None
    mitre_techniques: list[str] | None = None
    tags: list[str] | None = None
    is_enabled: bool | None = None


class CorrelationRuleResponse(CorrelationRuleBase):
    id: int
    is_enabled: bool
    created_at: datetime
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class CorrelationAlertBase(BaseModel):
    rule_name: str
    severity: str
    message: str
    attack_phase: str | None = None
    kill_chain_stage: str | None = None
    risk_score: float = 0.0
    confidence: float = 0.0
    matched_events: list[dict[str, Any]] = Field(default_factory=list)
    alert_metadata: dict[str, Any] = Field(default_factory=dict)


class CorrelationAlertResponse(CorrelationAlertBase):
    id: int
    rule_id: int | None = None
    status: str
    analyst: str | None = None
    analyst_notes: str | None = None
    analyzed_at: datetime | None = None
    forwarded_to_augur: bool = False
    augur_forwarded_at: datetime | None = None
    created_at: datetime
    updated_at: datetime | None = None

    model_config = ConfigDict(from_attributes=True)


class CorrelationAlertAnalyzeRequest(BaseModel):
    status: str = Field(default="analyzed", pattern="^(in_review|analyzed|resolved)$")
    analyst: str = Field(..., min_length=1, max_length=100)
    notes: str = Field(default="", max_length=5000)


class CorrelationAlertForwardRequest(BaseModel):
    analyst: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default="", max_length=5000)


class CorrelationAlertStats(BaseModel):
    total: int
    open: int
    acknowledged: int
    resolved: int
    by_severity: dict[str, int]
    by_rule: dict[str, int]
    top_attack_phases: list[dict[str, Any]]


class EventInput(BaseModel):
    timestamp: datetime | None = None
    source: str
    level: str = "info"
    message: str
    source_ip: str | None = None
    user: str | None = None
    category: str | None = None
    raw_data: dict[str, Any] | None = None


class EventBatchInput(BaseModel):
    events: list[EventInput]
