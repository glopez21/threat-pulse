from pydantic import BaseModel, ConfigDict
from typing import Optional, List, Dict, Any
from datetime import datetime


class FlowIngest(BaseModel):
    source_ip: str
    source_port: Optional[int] = None
    destination_ip: str
    destination_port: Optional[int] = None
    protocol: str
    bytes_in: int = 0
    bytes_out: int = 0
    packets_in: int = 0
    packets_out: int = 0
    flags: Optional[str] = None
    start_time: datetime
    end_time: Optional[datetime] = None


class FlowResponse(BaseModel):
    id: int
    session_id: Optional[str]
    source_ip: str
    source_port: Optional[int]
    destination_ip: str
    destination_port: Optional[int]
    protocol: str
    bytes_in: int
    bytes_out: int
    packets_in: int
    packets_out: int
    duration: Optional[int]
    start_time: datetime
    end_time: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class TrafficStats(BaseModel):
    total_flows: int
    total_bytes: int
    total_packets: int
    top_talkers: List[Dict[str, Any]]
    top_protocols: Dict[str, int]
    time_range: Dict[str, datetime]


class PCAPUpload(BaseModel):
    session_name: str


class PacketAnalysis(BaseModel):
    session_id: int
    packets_analyzed: int
    protocols_found: Dict[str, int]
    top_sources: List[Dict[str, Any]]
    top_destinations: List[Dict[str, Any]]
    alerts_generated: int


class SignatureBase(BaseModel):
    name: str
    description: Optional[str] = None
    signature_type: str
    pattern: Optional[str] = None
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
    source_ip: Optional[str]
    destination_ip: Optional[str]
    description: Optional[str]
    status: str
    false_positive: bool
    created_at: datetime
    acknowledged_at: Optional[datetime]
    resolved_at: Optional[datetime]

    model_config = ConfigDict(from_attributes=True)


class PortScanResponse(BaseModel):
    id: int
    source_ip: str
    target_ips: List[str]
    ports_scanned: List[int]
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
    top_attack_sources: List[Dict[str, Any]]
    protocol_distribution: Dict[str, int]
