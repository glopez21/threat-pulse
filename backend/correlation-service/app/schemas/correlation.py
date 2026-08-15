from pydantic import BaseModel, Field, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class CorrelationRuleBase(BaseModel):
    name: str
    description: Optional[str] = None
    severity: str = "medium"
    correlation_type: str = "threshold"
    conditions: List[Dict[str, Any]]
    time_window: int = 300
    threshold: int = 5
    required_fields: List[str] = Field(default_factory=list)
    auto_response: Dict[str, Any] = Field(default_factory=dict)
    kill_chain_stage: Optional[str] = None
    mitre_techniques: List[str] = Field(default_factory=list)
    tags: List[str] = Field(default_factory=list)


class CorrelationRuleCreate(CorrelationRuleBase):
    pass


class CorrelationRuleUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    correlation_type: Optional[str] = None
    conditions: Optional[List[Dict[str, Any]]] = None
    time_window: Optional[int] = None
    threshold: Optional[int] = None
    required_fields: Optional[List[str]] = None
    auto_response: Optional[Dict[str, Any]] = None
    kill_chain_stage: Optional[str] = None
    mitre_techniques: Optional[List[str]] = None
    tags: Optional[List[str]] = None
    is_enabled: Optional[bool] = None


class CorrelationRuleResponse(CorrelationRuleBase):
    id: int
    is_enabled: bool
    created_at: datetime
    updated_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class CorrelationAlertBase(BaseModel):
    rule_name: str
    severity: str
    message: str
    attack_phase: Optional[str] = None
    kill_chain_stage: Optional[str] = None
    risk_score: float = 0.0
    confidence: float = 0.0
    matched_events: List[Dict[str, Any]] = Field(default_factory=list)
    alert_metadata: Dict[str, Any] = Field(default_factory=dict)


class CorrelationAlertResponse(CorrelationAlertBase):
    id: int
    rule_id: Optional[int] = None
    status: str
    created_at: datetime
    updated_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)


class CorrelationAlertStats(BaseModel):
    total: int
    open: int
    acknowledged: int
    resolved: int
    by_severity: Dict[str, int]
    by_rule: Dict[str, int]
    top_attack_phases: List[Dict[str, Any]]


class EventInput(BaseModel):
    timestamp: Optional[datetime] = None
    source: str
    level: str = "info"
    message: str
    source_ip: Optional[str] = None
    user: Optional[str] = None
    category: Optional[str] = None
    raw_data: Optional[Dict[str, Any]] = None


class EventBatchInput(BaseModel):
    events: List[EventInput]
