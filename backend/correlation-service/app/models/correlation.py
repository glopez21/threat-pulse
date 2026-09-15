from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship
from sqlalchemy.sql import func

from app.core.database import Base


class CorrelationRule(Base):
    __tablename__ = "correlation_rules"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(200), unique=True, nullable=False)
    description = Column(Text)
    severity = Column(String(20), nullable=False, default="medium")
    correlation_type = Column(String(50), nullable=False, default="threshold")
    conditions = Column(JSON, nullable=False)
    time_window = Column(Integer, nullable=False, default=300)
    threshold = Column(Integer, nullable=False, default=5)
    required_fields = Column(JSON, default=[])
    auto_response = Column(JSON, default={})
    is_enabled = Column(Boolean, default=True)
    kill_chain_stage = Column(String(50))
    mitre_techniques = Column(JSON, default=[])
    tags = Column(JSON, default=[])
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    alerts = relationship("CorrelationAlert", back_populates="rule")


class CorrelationAlert(Base):
    __tablename__ = "correlation_alerts"

    id = Column(Integer, primary_key=True, index=True)
    rule_id = Column(Integer, ForeignKey("correlation_rules.id"))
    rule_name = Column(String(200), nullable=False)
    severity = Column(String(20), nullable=False)
    message = Column(Text, nullable=False)
    attack_phase = Column(String(100))
    kill_chain_stage = Column(String(50))
    risk_score = Column(Float, default=0.0)
    confidence = Column(Float, default=0.0)
    matched_events = Column(JSON, default=[])
    status = Column(String(20), default="open", index=True)
    alert_metadata = Column("metadata", JSON, default={})
    analyst = Column(String(100))  # analyst who performed the review
    analyst_notes = Column(Text)
    analyzed_at = Column(DateTime(timezone=True))
    forwarded_to_augur = Column(Boolean, default=False)
    augur_forwarded_at = Column(DateTime(timezone=True))
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)
    updated_at = Column(DateTime(timezone=True), onupdate=func.now())
    rule = relationship("CorrelationRule", back_populates="alerts")

    __table_args__ = (Index("idx_corr_alert_created_severity", "created_at", "severity"),)
