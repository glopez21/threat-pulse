"""
Pydantic schemas for API request/response validation.
"""

from pydantic import BaseModel, Field, EmailStr, ConfigDict
from typing import Optional, List
from datetime import datetime
from enum import Enum


class SeverityLevel(str, Enum):
    """
    Alert severity levels in ascending order of priority.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ChannelType(str, Enum):
    """
    Supported notification channel types.
    """

    EMAIL = "email"
    SLACK = "slack"
    DISCORD = "discord"
    TELEGRAM = "telegram"
    PAGERDUTY = "pagerduty"
    WEBHOOK = "webhook"


class NotificationStatus(str, Enum):
    """
    Status of a sent notification.
    """

    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    RATE_LIMITED = "rate_limited"


class AlertBase(BaseModel):
    """
    Base schema for incoming alerts.
    """

    title: str = Field(..., min_length=1, max_length=500)
    message: str = Field(..., min_length=1)
    severity: SeverityLevel = SeverityLevel.MEDIUM
    source: str = Field(default="unknown")
    source_ip: Optional[str] = None
    user: Optional[str] = None
    metadata: dict = Field(default_factory=dict)


class AlertCreate(AlertBase):
    """
    Schema for creating a new alert.
    """

    channels: Optional[List[ChannelType]] = None  # If None, use routing rules
    incident_id: Optional[int] = None


class AlertResponse(AlertBase):
    """
    Schema for alert response.
    """

    id: int
    status: str = "open"  # open | in_review | analyzed | resolved
    analyst: Optional[str] = None
    analyst_notes: Optional[str] = None
    analyzed_at: Optional[datetime] = None
    forwarded_to_augur: bool = False
    augur_forwarded_at: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AlertAnalyzeRequest(BaseModel):
    """
    Schema for analyzing an alert as an analyst.
    """

    status: str = Field(default="analyzed", pattern="^(in_review|analyzed|resolved)$")
    analyst: str = Field(..., min_length=1, max_length=100)
    notes: str = Field(default="", max_length=5000)


class AlertForwardRequest(BaseModel):
    """
    Schema for forwarding an alert to the Augur tier-2 hub.
    """

    analyst: Optional[str] = Field(default=None, max_length=100)
    notes: Optional[str] = Field(default="", max_length=5000)


class AlertEvent(AlertBase):
    """
    Schema for alert events received from Redis pub/sub.
    """

    alert_id: Optional[str] = None
    correlation_id: Optional[str] = None
    mitre_techniques: Optional[List[str]] = None
    kill_chain_stage: Optional[str] = None
    event_count: Optional[int] = None


# Channel Configuration Schemas


class EmailChannelConfig(BaseModel):
    """
    Configuration for email channel.
    """

    smtp_host: str = Field(default="localhost")
    smtp_port: int = Field(default=587)
    smtp_user: str = Field(default="")
    smtp_password: str = Field(default="")
    from_email: EmailStr
    from_name: str = Field(default="ThreatPulse Alerts")
    recipients: List[EmailStr]
    use_tls: bool = Field(default=True)


class SlackChannelConfig(BaseModel):
    """
    Configuration for Slack channel.
    """

    webhook_url: str
    channel: Optional[str] = None
    username: str = Field(default="ThreatPulse Alerts")
    avatar_url: Optional[str] = None


class DiscordChannelConfig(BaseModel):
    """
    Configuration for Discord channel.
    """

    webhook_url: str
    username: str = Field(default="ThreatPulse Alerts")
    avatar_url: Optional[str] = None


class TelegramChannelConfig(BaseModel):
    """
    Configuration for Telegram channel.
    """

    bot_token: str
    chat_id: str
    parse_mode: str = Field(default="HTML")


class PagerDutyChannelConfig(BaseModel):
    """
    Configuration for PagerDuty channel.
    """

    integration_key: str
    routing_key: Optional[str] = None


class ChannelConfigBase(BaseModel):
    """
    Base schema for channel configuration.
    """

    name: str = Field(..., min_length=1, max_length=100)
    channel_type: ChannelType
    enabled: bool = True
    severity_min: SeverityLevel = SeverityLevel.LOW


class ChannelConfigCreate(ChannelConfigBase):
    """
    Schema for creating a channel configuration.
    """

    config: dict


class ChannelConfigUpdate(BaseModel):
    """
    Schema for updating a channel configuration.
    """

    name: Optional[str] = None
    enabled: Optional[bool] = None
    severity_min: Optional[SeverityLevel] = None
    config: Optional[dict] = None


class ChannelConfigResponse(ChannelConfigBase):
    """
    Schema for channel configuration response.
    """

    id: int
    config: dict
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


# Notification Log Schemas


class NotificationLogBase(BaseModel):
    """
    Base schema for notification log entries.
    """

    alert_id: str
    channel_type: ChannelType
    status: NotificationStatus
    error_message: Optional[str] = None


class NotificationLogCreate(NotificationLogBase):
    """
    Schema for creating a notification log entry.
    """

    channel_config_id: Optional[int] = None


class NotificationLogResponse(NotificationLogBase):
    """
    Schema for notification log response.
    """

    id: int
    channel_config_id: Optional[int]
    sent_at: datetime

    model_config = ConfigDict(from_attributes=True)


# Subscription Schemas


class AlertSubscriptionBase(BaseModel):
    """
    Base schema for alert subscriptions.
    """

    severity: List[SeverityLevel]
    channels: List[ChannelType]


class AlertSubscriptionCreate(AlertSubscriptionBase):
    """
    Schema for creating an alert subscription.
    """

    user_id: Optional[int] = None
    filters: dict = Field(default_factory=dict)


class AlertSubscriptionResponse(AlertSubscriptionBase):
    """
    Schema for alert subscription response.
    """

    id: int
    user_id: Optional[int]
    filters: dict
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


# Channel Test Schema


class ChannelTestRequest(BaseModel):
    """
    Schema for testing a channel configuration.
    """

    test_message: str = Field(
        default="This is a test notification from ThreatPulse Alerting Service."
    )
    test_severity: SeverityLevel = Field(default=SeverityLevel.INFO)
