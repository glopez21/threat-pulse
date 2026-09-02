from pydantic import BaseModel, ConfigDict, Field
from typing import Optional, List, Dict, Any
from datetime import datetime


class LogSourceBase(BaseModel):
    name: str
    source_type: str
    host: Optional[str] = None
    port: Optional[int] = None


class LogSourceResponse(LogSourceBase):
    id: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class LogEntryCreate(BaseModel):
    timestamp: Optional[datetime] = None
    level: str
    source: str
    message: str
    raw_data: Optional[Dict[str, Any]] = None
    normalized_data: Optional[Dict[str, Any]] = None
    ip_address: Optional[str] = None
    user: Optional[str] = None
    category: Optional[str] = None


class LogEntryResponse(BaseModel):
    id: int
    timestamp: datetime
    level: str
    source: str
    message: str
    normalized_data: Optional[Dict[str, Any]]
    ip_address: Optional[str]
    user: Optional[str]
    category: Optional[str]
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class LogBatchRequest(BaseModel):
    logs: List[LogEntryCreate]

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "logs": [
                    {
                        "timestamp": "2026-04-21T10:00:00Z",
                        "level": "warning",
                        "source": "arclight",
                        "message": "Example log entry",
                        "category": "alert",
                    }
                ]
            }
        }
    )


class LogStats(BaseModel):
    total_logs: int
    by_level: Dict[str, int]
    by_source: Dict[str, int]
    by_category: Dict[str, int]
    time_range: Dict[str, datetime]


class DetectionRuleBase(BaseModel):
    name: str
    description: Optional[str] = None
    rule_type: str
    severity: str
    pattern: Optional[str] = None
    conditions: Optional[Dict[str, Any]] = None


class DetectionRuleCreate(DetectionRuleBase):
    pass


class DetectionRuleResponse(DetectionRuleBase):
    id: int
    is_enabled: bool
    created_at: datetime
    updated_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class AlertBase(BaseModel):
    title: str
    description: Optional[str] = None
    severity: str
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None


class AlertResponse(BaseModel):
    id: int
    title: str
    description: Optional[str]
    severity: str
    status: str
    source_ip: Optional[str]
    destination_ip: Optional[str]
    action_taken: Optional[str]
    acknowledged_by: Optional[str]
    acknowledged_at: Optional[datetime]
    analyst: Optional[str]
    analyst_notes: Optional[str]
    analyzed_at: Optional[datetime]
    forwarded_to_augur: bool
    augur_forwarded_at: Optional[datetime]
    created_at: datetime
    updated_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class AlertAnalyzeRequest(BaseModel):
    status: str = Field(default="analyzed", pattern="^(in_review|analyzed|resolved)$")
    analyst: str = Field(..., min_length=1, max_length=100)
    notes: str = Field(default="", max_length=5000)


class AlertForwardRequest(BaseModel):
    analyst: Optional[str] = Field(default=None, max_length=100)
    notes: Optional[str] = Field(default="", max_length=5000)


class AlertStats(BaseModel):
    total: int
    open: int
    acknowledged: int
    resolved: int
    by_severity: Dict[str, int]


class DashboardSummary(BaseModel):
    total_logs_24h: int
    total_alerts_24h: int
    critical_alerts: int
    top_sources: List[Dict[str, Any]]
    severity_breakdown: Dict[str, int]
    threat_indicators_count: int


class RuleTestRequest(BaseModel):
    log_data: Dict[str, Any]


class RuleTestResponse(BaseModel):
    matched: bool
    matched_fields: List[str] = []
    confidence: int = 0
