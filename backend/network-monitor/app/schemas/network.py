from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict


class FlowIngest(BaseModel):
    source_ip: str
    source_port: int | None = None
    destination_ip: str
    destination_port: int | None = None
    protocol: str
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    flags: str | None = None
    start_time: datetime
    end_time: datetime | None = None


class FlowResponse(BaseModel):
    id: int
    session_id: str | None
    source_ip: str
    source_port: int | None
    destination_ip: str
    destination_port: int | None
    protocol: str
    bytes_in: int
    bytes_out: int
    packets_in: int
    packets_out: int
    duration: int | None
    start_time: datetime
    end_time: datetime | None

    model_config = ConfigDict(from_attributes=True)


class TrafficStats(BaseModel):
    total_flows: int
    total_bytes: int
    total_packets: int
    top_talkers: list[dict[str, Any]]
    top_protocols: dict[str, int]
    time_range: dict[str, datetime]


class PCAPUpload(BaseModel):
    session_name: str


class PacketAnalysis(BaseModel):
    session_id: int
    packets_analyzed: int
    protocols_found: dict[str, int]
    top_sources: list[dict[str, Any]]
    top_destinations: list[dict[str, Any]]
    alerts_generated: int


class SignatureBase(BaseModel):
    name: str
    description: str | None = None
    signature_type: str
    pattern: str | None = None
    severity: str


class SignatureCreate(SignatureBase):
    pass


class SignatureResponse(SignatureBase):
    id: int
    is_enabled: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class IntrusionAlertResponse(BaseModel):
    id: int
    alert_type: str
    severity: str
    source_ip: str | None
    destination_ip: str | None
    description: str | None
    status: str
    false_positive: bool
    created_at: datetime
    acknowledged_at: datetime | None
    resolved_at: datetime | None

    model_config = ConfigDict(from_attributes=True)


class PortScanResponse(BaseModel):
    id: int
    source_ip: str
    target_ips: list[str]
    ports_scanned: list[int]
    scan_type: str
    packet_count: int
    time_window: int
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NetworkDashboard(BaseModel):
    total_flows_24h: int
    total_alerts_24h: int
    critical_alerts: int
    port_scans_detected: int
    top_attack_sources: list[dict[str, Any]]
    protocol_distribution: dict[str, int]
