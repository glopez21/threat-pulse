"""
SQLAlchemy database models for the alerting service.
"""

from sqlalchemy import (
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    Text,
    ForeignKey,
    JSON,
)
from sqlalchemy.orm import relationship
from datetime import datetime, timezone
import enum

from app.database import Base


class ChannelTypeEnum(str, enum.Enum):
    """
    Channel types as database enum.
    """

    EMAIL = "email"
    SLACK = "slack"
    DISCORD = "discord"
    TELEGRAM = "telegram"
    PAGERDUTY = "pagerduty"


class NotificationStatusEnum(str, enum.Enum):
    """
    Notification status as database enum.
    """

    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    RATE_LIMITED = "rate_limited"


class SeverityLevelEnum(str, enum.Enum):
    """
    Severity levels as database enum.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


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
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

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
    sent_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)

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
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), onupdate=lambda: datetime.now(timezone.utc))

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
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc), index=True)

    # Relationship to notifications
    notifications = relationship("NotificationLog", back_populates="alert_record")

    def __repr__(self):
        return f"<AlertRecord(id={self.id}, title='{self.title}', severity='{self.severity}')>"
