from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from pydantic import BaseModel, Field


class AuthEventPayload(BaseModel):
    user_id: str
    timestamp: Optional[datetime] = None
    event_type: str = "login"
    source_ip: Optional[str] = None
    geo_city: Optional[str] = None
    geo_country: Optional[str] = None
    geo_lat: Optional[float] = None
    geo_lon: Optional[float] = None
    device_id: Optional[str] = None
    user_agent: Optional[str] = None
    success: bool = True
    failure_reason: Optional[str] = None
    auth_method: Optional[str] = None
    raw_event: Optional[Dict[str, Any]] = None


class NetEventPayload(BaseModel):
    host_id: str
    timestamp: Optional[datetime] = None
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    bytes_sent: int = 0
    bytes_received: int = 0
    duration_sec: Optional[float] = None
    dns_query: Optional[str] = None
    conn_state: Optional[str] = None
    raw_event: Optional[Dict[str, Any]] = None


class DataEventPayload(BaseModel):
    user_id: str
    timestamp: Optional[datetime] = None
    resource_path: Optional[str] = None
    resource_type: Optional[str] = None
    operation: str = "read"
    bytes_read: int = 0
    bytes_written: int = 0
    is_sensitive: bool = False
    classification_label: Optional[str] = None
    app_name: Optional[str] = None
    raw_event: Optional[Dict[str, Any]] = None


class ProcEventPayload(BaseModel):
    host_id: str
    timestamp: Optional[datetime] = None
    process_name: Optional[str] = None
    process_path: Optional[str] = None
    parent_process_name: Optional[str] = None
    parent_process_path: Optional[str] = None
    command_line: Optional[str] = None
    user_id: Optional[str] = None
    dll_loaded: Optional[List[str]] = None
    script_content: Optional[str] = None
    exit_code: Optional[int] = None
    raw_event: Optional[Dict[str, Any]] = None


class UserScoreResponse(BaseModel):
    user_id: str
    axis: str
    score: float
    features: Dict[str, float]
    timestamp: datetime


class ScoreTimelinePoint(BaseModel):
    timestamp: datetime
    score: float
    axis: str
    features: Dict[str, float]


class ScoreTimelineResponse(BaseModel):
    user_id: str
    points: List[ScoreTimelinePoint]


class UebaAlertResponse(BaseModel):
    id: str
    user_id: str
    timestamp: datetime
    score: float
    severity: str
    title: str
    detail: Optional[str]
    evidence: Optional[Union[list, dict]]
    recommended_action: Optional[str]
    status: str
    rule_name: Optional[str]
    axis: Optional[str]


class AlertStatusUpdate(BaseModel):
    status: str = Field(pattern=r"^(open|acknowledged|investigating|resolved|false_positive)$")


class AlertListResponse(BaseModel):
    alerts: List[UebaAlertResponse]
    total: int


class UserSummaryResponse(BaseModel):
    id: str
    username: str
    department: str = "Unknown"
    score: float
    severity: str
    axes_triggered: List[str]
    last_activity: datetime


class UserListResponse(BaseModel):
    users: List[UserSummaryResponse]
    total: int


class IngestResponse(BaseModel):
    status: str = "ok"
    event_id: str
