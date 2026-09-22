"""
SQLAlchemy database models for the alerting service.
"""

import enum
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import relationship

from app.database import Base


class ChannelTypeEnum(enum.StrEnum):
    """
    Channel types as database enum.
    """

    EMAIL = "email"
    SLACK = "slack"
    DISCORD = "discord"
    TELEGRAM = "telegram"
    PAGERDUTY = "pagerduty"


class NotificationStatusEnum(enum.StrEnum):
    """
    Notification status as database enum.
    """

    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    RATE_LIMITED = "rate_limited"


class SeverityLevelEnum(enum.StrEnum):
    """
    Severity levels as database enum.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class AlertStatusEnum(enum.StrEnum):
    """
    Alert/case lifecycle states for the Tier-1 console.

    States and the transition graph live in app.services.lifecycle; the
    'open' value is kept as a legacy alias for 'new' so existing records
    (the 156k rows created before the lifecycle existed) remain valid.
    """

    NEW = "new"
    OPEN = "open"
    TRIAGED = "triaged"
    ASSIGNED = "assigned"
    RESOLVING = "resolving"
    RESOLVED = "resolved"
    ESCALATED = "escalated"
    IN_AUGUR = "in_augur"
    CLOSED_BY_AUGUR = "closed_by_augur"
    REOPENED = "reopened"
    DEFERRED = "deferred"


class ChannelConfig(Base):
    """
    Channel configuration model.

    Stores configuration for each notification channel (email, slack, etc.)
    """

    __tablename__ = "alerting_channel_configs"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(100), nullable=False, unique=True)
    channel_type = Column(String(50), nullable=False, index=True)
    config = Column(JSON, nullable=False)  # Channel-specific config (webhook URLs, tokens, etc.)
    enabled = Column(Boolean, default=True)
    severity_min = Column(String(20), default="low")  # Minimum severity for this channel
    created_at = Column(DateTime, default=lambda: datetime.utcnow())
    updated_at = Column(
        DateTime, default=lambda: datetime.utcnow(), onupdate=lambda: datetime.utcnow()
    )

    # Relationship to notification logs
    notifications = relationship("NotificationLog", back_populates="channel_config")

    def __repr__(self):
        return f"<ChannelConfig(id={self.id}, name='{self.name}', type='{self.channel_type}')>"


class NotificationLog(Base):
    """
    Notification log model.

    Tracks all notification attempts and their status.
    """

    __tablename__ = "alerting_notification_logs"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(String(100), nullable=False, index=True)
    channel_type = Column(String(50), nullable=False)
    channel_config_id = Column(Integer, ForeignKey("alerting_channel_configs.id"), nullable=True)
    status = Column(String(20), default="pending", index=True)
    error_message = Column(Text, nullable=True)
    sent_at = Column(DateTime, default=lambda: datetime.utcnow(), index=True)

    # Relationship to channel config
    channel_config = relationship("ChannelConfig", back_populates="notifications")

    def __repr__(self):
        return (
            f"<NotificationLog(id={self.id}, alert_id='{self.alert_id}', status='{self.status}')>"
        )


class AlertSubscription(Base):
    """
    Alert subscription model.

    Tracks user preferences for which alerts they want to receive.
    """

    __tablename__ = "alerting_subscriptions"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, nullable=True, index=True)  # Null for system-wide subscriptions
    name = Column(String(100), nullable=True)  # Optional name for the subscription
    severity = Column(JSON, nullable=False)  # List of severity levels
    channels = Column(JSON, nullable=False)  # List of channel types
    filters = Column(JSON, default=dict)  # Optional filters (source, category, etc.)
    enabled = Column(Boolean, default=True)
    created_at = Column(DateTime, default=lambda: datetime.utcnow())
    updated_at = Column(
        DateTime, default=lambda: datetime.utcnow(), onupdate=lambda: datetime.utcnow()
    )

    def __repr__(self):
        return f"<AlertSubscription(id={self.id}, user_id={self.user_id})>"


class AlertRecord(Base):
    """
    Alert record model.

    Stores a record of each incoming alert for auditing.
    """

    __tablename__ = "alerting_alerts"

    id = Column(Integer, primary_key=True, index=True)
    external_id = Column(String(100), unique=True, nullable=True)  # ID from source system
    title = Column(String(500), nullable=False)
    message = Column(Text, nullable=False)
    severity = Column(String(20), nullable=False, index=True)
    source = Column(String(100), nullable=True)
    source_ip = Column(String(45), nullable=True)
    user = Column(String(100), nullable=True)
    alert_metadata = Column(JSON, default=dict)
    incident_id = Column(Integer, nullable=True)
    status = Column(String(20), default="open", index=True)
    analyst = Column(String(100), nullable=True)
    analyst_notes = Column(Text, nullable=True)
    analyzed_at = Column(DateTime(timezone=True), nullable=True)
    forwarded_to_augur = Column(Boolean, default=False)
    augur_forwarded_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.utcnow(), index=True)

    # --- lifecycle additions ---
    dedupe_key = Column(String(500), nullable=True, index=True)
    occurrence_count = Column(Integer, default=1, nullable=False)
    first_seen_at = Column(DateTime(timezone=True), nullable=True)
    last_seen_at = Column(DateTime(timezone=True), nullable=True)
    assigned_to = Column(String(100), nullable=True)
    assigned_at = Column(DateTime(timezone=True), nullable=True)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    reopened_at = Column(DateTime(timezone=True), nullable=True)
    escalation_id = Column(String(200), nullable=True)
    augur_case_id = Column(String(200), nullable=True)
    augur_case_url = Column(String(500), nullable=True)
    closed_at = Column(DateTime(timezone=True), nullable=True)
    deferred_at = Column(DateTime(timezone=True), nullable=True)
    # Escalation tier an L1 analyst defers to (l2 | supervision | engineer).
    # Lifecycle status stays ``deferred``; this records where it was sent up.
    deferred_to = Column(String(50), nullable=True)
    # First analyst acknowledgment: time of the first transition out of
    # new/open. Drives the ops "time to triage" metric (created_at -> triaged_at).
    triaged_at = Column(DateTime(timezone=True), nullable=True)
    # Analyst verdict that this alert was a false positive (no threat actioned).
    false_positive = Column(Boolean, default=False, nullable=False)

    # NOTE: NotificationLog.alert_id stores an external alert id (string), not a
    # FK to this table's PK, so no ORM relationship is defined here.

    def __repr__(self):
        return f"<AlertRecord(id={self.id}, title='{self.title}', severity='{self.severity}')>"
