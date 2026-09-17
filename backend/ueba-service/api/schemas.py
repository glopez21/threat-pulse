from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class AuthEventPayload(BaseModel):
    user_id: str
    timestamp: datetime | None = None
    event_type: str = "login"
    source_ip: str | None = None
    geo_city: str | None = None
    geo_country: str | None = None
    geo_lat: float | None = None
    geo_lon: float | None = None
    device_id: str | None = None
    user_agent: str | None = None
    success: bool = True
    failure_reason: str | None = None
    auth_method: str | None = None
    raw_event: dict[str, Any] | None = None


class NetEventPayload(BaseModel):
    host_id: str
    timestamp: datetime | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    protocol: str | None = None
    bytes_sent: int = 0
    bytes_received: int = 0
    duration_sec: float | None = None
    dns_query: str | None = None
    conn_state: str | None = None
    raw_event: dict[str, Any] | None = None


class DataEventPayload(BaseModel):
    user_id: str
    timestamp: datetime | None = None
    resource_path: str | None = None
    resource_type: str | None = None
    operation: str = "read"
    bytes_read: int = 0
    bytes_written: int = 0
    is_sensitive: bool = False
    classification_label: str | None = None
    app_name: str | None = None
    raw_event: dict[str, Any] | None = None


class ProcEventPayload(BaseModel):
    host_id: str
    timestamp: datetime | None = None
    process_name: str | None = None
    process_path: str | None = None
    parent_process_name: str | None = None
    parent_process_path: str | None = None
    command_line: str | None = None
    user_id: str | None = None
    dll_loaded: list[str] | None = None
    script_content: str | None = None
    exit_code: int | None = None
    raw_event: dict[str, Any] | None = None


class UserScoreResponse(BaseModel):
    user_id: str
    axis: str
    score: float
    features: dict[str, float]
    timestamp: datetime


class ScoreTimelinePoint(BaseModel):
    timestamp: datetime
    score: float
    axis: str
    features: dict[str, float]


class ScoreTimelineResponse(BaseModel):
    user_id: str
    points: list[ScoreTimelinePoint]


class UebaAlertResponse(BaseModel):
    id: str
    user_id: str
    timestamp: datetime
    score: float
    severity: str
    title: str
    detail: str | None
    evidence: list | dict | None
    recommended_action: str | None
    status: str
    rule_name: str | None
    axis: str | None
    analyst: str | None = None
    analyst_notes: str | None = None
    analyzed_at: datetime | None = None
    assigned_to: str | None = None
    assigned_at: datetime | None = None
    resolved_at: datetime | None = None
    deferred_at: datetime | None = None
    reopened_at: datetime | None = None
    deferred_to: str | None = None


class AlertStatusUpdate(BaseModel):
    status: str = Field(
        pattern=r"^(open|triaged|assigned|resolving|resolved|deferred|reopened|acknowledged|investigating|false_positive)$"
    )
    analyst: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default="", max_length=5000)
    assignee: str | None = Field(default=None, max_length=100)
    deferred_to: str | None = Field(default=None, max_length=50)


class AlertListResponse(BaseModel):
    alerts: list[UebaAlertResponse]
    total: int


class UserSummaryResponse(BaseModel):
    id: str
    username: str
    department: str = "Unknown"
    score: float
    severity: str
    axes_triggered: list[str]
    last_activity: datetime


class UserListResponse(BaseModel):
    users: list[UserSummaryResponse]
    total: int


class IngestResponse(BaseModel):
    status: str = "ok"
    event_id: str
