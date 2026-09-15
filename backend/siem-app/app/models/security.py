from app.core.database import Base
from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func


class LogSource(Base):
    __tablename__ = "log_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), unique=True, nullable=False)
    source_type = Column(String(50), nullable=False)
    host = Column(String(255))
    port = Column(Integer)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    logs = relationship("LogEntry", back_populates="log_source")


class LogEntry(Base):
    __tablename__ = "log_entries"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), nullable=False, index=True)
    level = Column(String(20), nullable=False, index=True)
    source_name = Column(String(100), index=True)
    source_id = Column(Integer, ForeignKey("log_sources.id"))
    message = Column(Text, nullable=False)
    raw_data = Column(JSON)
    normalized_data = Column(JSON)
    ip_address = Column(String(45), index=True)
    user = Column(String(100), index=True)
    category = Column(String(50), index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    log_source = relationship("LogSource", back_populates="logs")
    alerts = relationship("Alert", back_populates="log_entry")

    @property
    def source(self):
        return self.source_name

    __table_args__ = (
        Index("idx_log_timestamp_level", "timestamp", "level"),
        Index("idx_log_source_category", "source_name", "category"),
    )


class DetectionRule(Base):
    __tablename__ = "detection_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), unique=True, nullable=False)
    description = Column(Text)
    rule_type = Column(String(50), nullable=False)
    severity = Column(String(20), nullable=False)
    pattern = Column(Text)
    conditions = Column(JSON)
    is_enabled = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    alerts = relationship("Alert", back_populates="rule")


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(500), nullable=False)
    description = Column(Text)
    severity = Column(String(20), nullable=False, index=True)
    status = Column(String(20), default="open", index=True)
    rule_id = Column(Integer, ForeignKey("detection_rules.id"))
    log_entry_id = Column(Integer, ForeignKey("log_entries.id"))
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    action_taken = Column(Text)
    acknowledged_by = Column(String(100))
    acknowledged_at = Column(DateTime(timezone=True))
    analyst = Column(String(100))  # analyst who performed the review
    analyst_notes = Column(Text)
    analyzed_at = Column(DateTime(timezone=True))
    forwarded_to_augur = Column(Boolean, default=False)
    augur_forwarded_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())

    rule = relationship("DetectionRule", back_populates="alerts")
    log_entry = relationship("LogEntry", back_populates="alerts")


class ThreatIntelligence(Base):
    __tablename__ = "threat_intelligence"

    id = Column(Integer, primary_key=True, index=True)
    indicator_type = Column(String(50), nullable=False)
    indicator_value = Column(String(500), unique=True, nullable=False)
    indicator_type2 = Column(String(50))
    source = Column(String(100))
    confidence = Column(Integer)
    tags = Column(JSON)
    first_seen = Column(DateTime(timezone=True))
    last_seen = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
