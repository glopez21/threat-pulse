import uuid
from datetime import UTC, datetime

from sqlalchemy import Column, DateTime, Float, Integer, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class AuthEvent(Base):
    __tablename__ = "ueba_auth_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    user_id = Column(String(255), nullable=False, index=True)
    event_type = Column(String(50), nullable=False)
    source_ip = Column(String(45), nullable=True)
    geo_city = Column(String(100), nullable=True)
    geo_country = Column(String(100), nullable=True)
    geo_lat = Column(Float, nullable=True)
    geo_lon = Column(Float, nullable=True)
    device_id = Column(String(255), nullable=True)
    user_agent = Column(String(512), nullable=True)
    success = Column(Integer, nullable=False, default=1)
    failure_reason = Column(String(255), nullable=True)
    auth_method = Column(String(50), nullable=True)
    raw_event = Column(JSONB, nullable=True)


class NetEvent(Base):
    __tablename__ = "ueba_net_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    host_id = Column(String(255), nullable=False, index=True)
    src_ip = Column(String(45), nullable=True)
    dst_ip = Column(String(45), nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=True)
    bytes_sent = Column(Integer, nullable=False, default=0)
    bytes_received = Column(Integer, nullable=False, default=0)
    duration_sec = Column(Float, nullable=True)
    dns_query = Column(String(512), nullable=True)
    conn_state = Column(String(20), nullable=True)
    raw_event = Column(JSONB, nullable=True)


class DataEvent(Base):
    __tablename__ = "ueba_data_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    user_id = Column(String(255), nullable=False, index=True)
    resource_path = Column(String(1024), nullable=True)
    resource_type = Column(String(50), nullable=True)
    operation = Column(String(20), nullable=False)
    bytes_read = Column(Integer, nullable=False, default=0)
    bytes_written = Column(Integer, nullable=False, default=0)
    is_sensitive = Column(Integer, nullable=False, default=0)
    classification_label = Column(String(100), nullable=True)
    app_name = Column(String(255), nullable=True)
    raw_event = Column(JSONB, nullable=True)


class ProcEvent(Base):
    __tablename__ = "ueba_proc_events"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    host_id = Column(String(255), nullable=False, index=True)
    process_name = Column(String(512), nullable=True)
    process_path = Column(String(1024), nullable=True)
    parent_process_name = Column(String(512), nullable=True)
    parent_process_path = Column(String(1024), nullable=True)
    command_line = Column(Text, nullable=True)
    user_id = Column(String(255), nullable=True)
    dll_loaded = Column(JSONB, nullable=True)
    script_content = Column(Text, nullable=True)
    exit_code = Column(Integer, nullable=True)
    raw_event = Column(JSONB, nullable=True)


class UserScore(Base):
    __tablename__ = "ueba_user_scores"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(String(255), nullable=False, index=True)
    axis = Column(String(50), nullable=False)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    score = Column(Float, nullable=False, default=0.0)
    features = Column(JSONB, nullable=True)
    model_version = Column(String(50), nullable=True)


class UebaAlert(Base):
    __tablename__ = "ueba_alerts"

    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(String(255), nullable=False, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.now(UTC))
    score = Column(Float, nullable=False, default=0.0)
    severity = Column(String(20), nullable=False, default="low")
    title = Column(String(255), nullable=False)
    detail = Column(Text, nullable=True)
    evidence = Column(JSONB, nullable=True)
    recommended_action = Column(Text, nullable=True)
    status = Column(String(20), nullable=False, default="open")
    rule_name = Column(String(100), nullable=True)
    axis = Column(String(50), nullable=True)

    # --- analyst workflow additions ---
    analyst = Column(String(100), nullable=True)
    analyst_notes = Column(Text, nullable=True)
    analyzed_at = Column(DateTime(timezone=True), nullable=True)
    assigned_to = Column(String(100), nullable=True)
    assigned_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    deferred_at = Column(DateTime(timezone=True), nullable=True)
    reopened_at = Column(DateTime(timezone=True), nullable=True)
    # Escalation tier an L1 analyst defers to (l2 | supervision | engineer).
    deferred_to = Column(String(50), nullable=True)
