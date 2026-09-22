"""
Pydantic schemas for API request/response validation.
"""

from datetime import datetime
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class SeverityLevel(StrEnum):
    """
    Alert severity levels in ascending order of priority.
    """

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ChannelType(StrEnum):
    """
    Supported notification channel types.
    """

    EMAIL = "email"
    SLACK = "slack"
    DISCORD = "discord"
    TELEGRAM = "telegram"
    PAGERDUTY = "pagerduty"
    WEBHOOK = "webhook"


class NotificationStatus(StrEnum):
    """
    Status of a sent notification.
    """

    PENDING = "pending"
    SENT = "sent"
    FAILED = "failed"
    RATE_LIMITED = "rate_limited"


class AlertStatus(StrEnum):
    """
    Alert/case lifecycle states (Tier-1 system of record).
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


class AlertBase(BaseModel):
    """
    Base schema for incoming alerts.
    """

    title: str = Field(..., min_length=1, max_length=500)
    message: str = Field(..., min_length=1)
    severity: SeverityLevel = SeverityLevel.MEDIUM
    source: str = Field(default="unknown")
    source_ip: str | None = None
    user: str | None = None
    metadata: dict = Field(default_factory=dict)


class AlertCreate(AlertBase):
    """
    Schema for creating a new alert.
    """

    channels: list[ChannelType] | None = None  # If None, use routing rules
    incident_id: int | None = None


class AlertResponse(AlertBase):
    """
    Schema for alert response.
    """

    id: int
    status: str = "open"
    analyst: str | None = None
    analyst_notes: str | None = None
    analyzed_at: datetime | None = None
    forwarded_to_augur: bool = False
    augur_forwarded_at: datetime | None = None
    created_at: datetime

    # lifecycle state
    occurrence_count: int = 1
    first_seen_at: datetime | None = None
    last_seen_at: datetime | None = None
    assigned_to: str | None = None
    assigned_at: datetime | None = None
    resolved_at: datetime | None = None
    escalated_at: datetime | None = None
    escalation_id: str | None = None
    augur_case_id: str | None = None
    augur_case_url: str | None = None
    closed_at: datetime | None = None
    deferred_at: datetime | None = None
    deferred_to: str | None = None
    # First analyst acknowledgment (first transition out of new/open).
    triaged_at: datetime | None = None
    # Analyst verdict that this alert was a false positive.
    false_positive: bool = False

    model_config = ConfigDict(from_attributes=True)


class AlertFalsePositiveRequest(BaseModel):
    """
    Schema for toggling the false-positive verdict on an alert.
    """

    false_positive: bool


class AlertAnalyzeRequest(BaseModel):
    """
    Schema for analyzing an alert as an analyst.
    """

    status: str = Field(default="analyzed", pattern="^(in_review|analyzed|resolved)$")
    analyst: str = Field(..., min_length=1, max_length=100)
    notes: str = Field(default="", max_length=5000)
    # Escalation tier the L1 analyst defers to (used when status is deferred).
    deferred_to: str | None = Field(default=None, max_length=50)


class AlertForwardRequest(BaseModel):
    """
    Schema for forwarding an alert to the Augur tier-2 hub.
    """

    analyst: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default="", max_length=5000)


class AlertTransitionRequest(BaseModel):
    """
    Schema for an explicit alert lifecycle transition.

    ``target`` must be a legal next state per the lifecycle state machine
    (see app.services.lifecycle). Optional ``assignee`` is required when the
    target is ``assigned``; ``notes``/``analyst`` are recorded as provenance.
    """

    target: AlertStatus
    assignee: str | None = Field(default=None, max_length=100)
    analyst: str | None = Field(default=None, max_length=100)
    notes: str | None = Field(default="", max_length=5000)
    # Escalation tier the L1 analyst defers to when target == deferred.
    deferred_to: str | None = Field(default=None, max_length=50)


class AugurWebhookPayload(BaseModel):
    """
    Inbound callback from the Augur tier-2 hub.

    Augur posts this to  POST /api/v1/webhooks/augur  when an escalated TP
    case changes state so ThreatPulse (the Tier-1 system of record) can
    close the loop locally.

    ``event`` values:
      - accepted      -> the case was accepted by Augur  (in_augur)
      - in_progress   -> Augur is actively working it    (in_augur)
      - resolved      -> Augur considers it handled       (closed_by_augur)
      - closed        -> identical to resolved            (closed_by_augur)
      - rejected      -> back to the analyst queue        (reopened)
      - note          -> metadata-only: append ``note`` to analyst_notes,
                         the lifecycle state is left untouched
    """

    alert_id: int
    event: str
    case_id: str | None = None
    case_url: str | None = None
    note: str | None = Field(default="", max_length=5000)


class AlertEvent(AlertBase):
    """
    Schema for alert events received from Redis pub/sub.
    """

    alert_id: str | None = None
    correlation_id: str | None = None
    mitre_techniques: list[str] | None = None
    kill_chain_stage: str | None = None
    event_count: int | None = None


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
    recipients: list[EmailStr]
    use_tls: bool = Field(default=True)


class SlackChannelConfig(BaseModel):
    """
    Configuration for Slack channel.
    """

    webhook_url: str
    channel: str | None = None
    username: str = Field(default="ThreatPulse Alerts")
    avatar_url: str | None = None


class DiscordChannelConfig(BaseModel):
    """
    Configuration for Discord channel.
    """

    webhook_url: str
    username: str = Field(default="ThreatPulse Alerts")
    avatar_url: str | None = None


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
    routing_key: str | None = None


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

    name: str | None = None
    enabled: bool | None = None
    severity_min: SeverityLevel | None = None
    config: dict | None = None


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
    error_message: str | None = None


class NotificationLogCreate(NotificationLogBase):
    """
    Schema for creating a notification log entry.
    """

    channel_config_id: int | None = None


class NotificationLogResponse(NotificationLogBase):
    """
    Schema for notification log response.
    """

    id: int
    channel_config_id: int | None
    sent_at: datetime

    model_config = ConfigDict(from_attributes=True)


# Subscription Schemas


class AlertSubscriptionBase(BaseModel):
    """
    Base schema for alert subscriptions.
    """

    severity: list[SeverityLevel]
    channels: list[ChannelType]


class AlertSubscriptionCreate(AlertSubscriptionBase):
    """
    Schema for creating an alert subscription.
    """

    user_id: int | None = None
    filters: dict = Field(default_factory=dict)


class AlertSubscriptionResponse(AlertSubscriptionBase):
    """
    Schema for alert subscription response.
    """

    id: int
    user_id: int | None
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
