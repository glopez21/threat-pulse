from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class LogSourceBase(BaseModel):
    name: str
    source_type: str
    host: str | None = None
    port: int | None = None


class LogSourceResponse(LogSourceBase):
    id: int
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class LogEntryCreate(BaseModel):
    timestamp: datetime | None = None
    level: str
    source: str
    message: str
    raw_data: dict[str, Any] | None = None
    normalized_data: dict[str, Any] | None = None
    ip_address: str | None = None
    user: str | None = None
    category: str | None = None


class LogEntryResponse(BaseModel):
    id: int
    timestamp: datetime
    level: str
    source: str
    message: str
    normalized_data: dict[str, Any] | None
    ip_address: str | None
    user: str | None
    category: str | None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class LogBatchRequest(BaseModel):
    logs: list[LogEntryCreate]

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
    by_level: dict[str, int]
    by_source: dict[str, int]
    by_category: dict[str, int]
    time_range: dict[str, datetime]


class DetectionRuleBase(BaseModel):
    name: str
    description: str | None = None
    rule_type: str
    severity: str
    pattern: str | None = None
    conditions: dict[str, Any] | None = None


class DetectionRuleCreate(DetectionRuleBase):
    pass


class DetectionRuleResponse(DetectionRuleBase):
    id: int
    is_enabled: bool
    created_at: datetime
    updated_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class AlertBase(BaseModel):
    title: str
    description: str | None = None
    severity: str
    source_ip: str | None = None
    destination_ip: str | None = None


class AlertResponse(BaseModel):
    id: int
    title: str
    description: str | None
    severity: str
    status: str
    source_ip: str | None
    destination_ip: str | None
    action_taken: str | None
    acknowledged_by: str | None
    acknowledged_at: datetime | None
    analyst: str | None
    analyst_notes: str | None
    analyzed_at: datetime | None
    forwarded_to_augur: bool
    augur_forwarded_at: datetime | None
    created_at: datetime
    updated_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class AlertAnalyzeRequest(BaseModel):
    status: str = Field(default="analyzed", pattern="^(in_review|analyzed|resolved)$")
    analyst: str = Field(..., min_length=1, max_length=100)
    notes: str = Field(default="", max_length=5000)


class AlertForwardRequest(BaseModel):
    analyst: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default="", max_length=5000)


class AlertStats(BaseModel):
    total: int
    open: int
    acknowledged: int
    resolved: int
    by_severity: dict[str, int]


class DashboardSummary(BaseModel):
    total_logs_24h: int
    total_alerts_24h: int
    critical_alerts: int
    top_sources: list[dict[str, Any]]
    severity_breakdown: dict[str, int]
    threat_indicators_count: int


class RuleTestRequest(BaseModel):
    log_data: dict[str, Any]


class RuleTestResponse(BaseModel):
    matched: bool
    matched_fields: list[str] = []
    confidence: int = 0
