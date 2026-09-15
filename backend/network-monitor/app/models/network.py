from app.core.database import Base
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.sql import func


class NetworkFlow(Base):
    __tablename__ = "network_flows"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(String(100), index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    source_port = Column(Integer)
    destination_ip = Column(String(45), nullable=False, index=True)
    destination_port = Column(Integer, index=True)
    protocol = Column(String(20), index=True)
    bytes_in = Column(BigInteger, default=0)
    bytes_out = Column(BigInteger, default=0)
    packets_in = Column(Integer, default=0)
    packets_out = Column(Integer, default=0)
    flags = Column(String(50))
    start_time = Column(DateTime(timezone=True), nullable=False)
    end_time = Column(DateTime(timezone=True))
    duration = Column(Integer)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("idx_flow_time", "start_time"),
        Index("idx_flow_src_dst", "source_ip", "destination_ip"),
    )


class PacketSession(Base):
    __tablename__ = "packet_sessions"

    id = Column(Integer, primary_key=True, index=True)
    session_name = Column(String(200), nullable=False)
    file_path = Column(String(500))
    file_size = Column(BigInteger)
    total_packets = Column(Integer)
    capture_duration = Column(Integer)
    status = Column(String(20), default="pending")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    completed_at = Column(DateTime(timezone=True))


class Packet(Base):
    __tablename__ = "packets"

    id = Column(Integer, primary_key=True, index=True)
    session_id = Column(Integer, nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False)
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    protocol = Column(String(20))
    length = Column(Integer)
    info = Column(Text)
    raw_data = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        Index("idx_packet_session", "session_id"),
        Index("idx_packet_time", "timestamp"),
    )


class DetectionSignature(Base):
    __tablename__ = "detection_signatures"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), unique=True, nullable=False)
    description = Column(Text)
    signature_type = Column(String(50), nullable=False)
    pattern = Column(Text)
    severity = Column(String(20), nullable=False)
    is_enabled = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())


class IntrusionAlert(Base):
    __tablename__ = "intrusion_alerts"

    id = Column(Integer, primary_key=True, index=True)
    alert_type = Column(String(100), nullable=False)
    severity = Column(String(20), nullable=False, index=True)
    source_ip = Column(String(45), index=True)
    destination_ip = Column(String(45))
    description = Column(Text)
    signature_id = Column(Integer)
    status = Column(String(20), default="open", index=True)
    false_positive = Column(Boolean, default=False)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    acknowledged_at = Column(DateTime(timezone=True))
    resolved_at = Column(DateTime(timezone=True))


class PortScanDetection(Base):
    __tablename__ = "port_scan_detections"

    id = Column(Integer, primary_key=True, index=True)
    source_ip = Column(String(45), nullable=False, index=True)
    target_ips = Column(JSON)
    ports_scanned = Column(JSON)
    scan_type = Column(String(50))
    packet_count = Column(Integer)
    time_window = Column(Integer)
    status = Column(String(20), default="detected")
    created_at = Column(DateTime(timezone=True), server_default=func.now())
