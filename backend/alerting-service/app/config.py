"""
Alerting Service Configuration

Loads configuration from environment variables with sensible defaults.
"""

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """
    Application settings loaded from environment variables.

    All settings can be overridden via environment variables or .env file.
    """

    # Application
    app_name: str = "ThreatPulse Alerting Service"
    debug: bool = False
    api_prefix: str = "/api/v1"

    # Database
    database_url: str = "postgresql+asyncpg://threatpulse:threatpulse123@postgres:5432/threatpulse"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # Redis
    redis_url: str = "redis://redis:6379"
    redis_channel_alerts: str = "alert:new"
    redis_channel_correlation: str = "correlation:alerts"
    redis_channel_threatintel: str = "threatintel:hits"
    redis_channel_ueba: str = "ueba:alerts"

    # JWT Authentication
    jwt_secret: str = "supersecretjwtkey123"
    jwt_algorithm: str = "HS256"
    jwt_expiration_hours: int = 24

    # Rate limiting (per channel)
    rate_limit_per_minute: int = 60
    rate_limit_burst: int = 10

    # Email configuration
    smtp_host: str = "localhost"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from_email: str = "alerts@threatpulse.local"
    smtp_from_name: str = "ThreatPulse Alerts"
    smtp_use_tls: bool = True

    # Slack configuration (default - can be overridden per channel)
    slack_default_webhook: str = ""
    slack_default_username: str = "ThreatPulse Alerts"

    # Discord configuration (default - can be overridden per channel)
    discord_default_webhook: str = ""
    discord_default_username: str = "ThreatPulse Alerts"

    # Telegram configuration (default - can be overridden per channel)
    telegram_default_bot_token: str = ""
    telegram_default_chat_id: str = ""

    # PagerDuty configuration (default - can be overridden per channel)
    pagerduty_default_integration_key: str = ""

    # Alert routing rules
    # Severity thresholds for auto-routing to different channels
    routing_critical_channels: list[str] = ["pagerduty", "slack", "email"]
    routing_high_channels: list[str] = ["slack", "email"]
    routing_medium_channels: list[str] = ["slack"]
    routing_low_channels: list[str] = ["email"]
    routing_info_channels: list[str] = []

    # Incident bridge
    incident_service_url: str = "http://incident-response:8000"
    incident_min_severity: str = "high"

    # Automation / SOAR trigger
    automation_service_url: str = "http://security-orchestrator:8000"
    automation_min_severity: str = "high"
    soar_webhook_url: str = "http://n8n:5678/webhook/soar/alert"
    # Minimum seconds before re-triggering automation for the same source IP,
    # and before re-attempting incident creation for the same alert signature.
    automation_dedupe_seconds: int = 300
    incident_dedupe_seconds: int = 3600

    # Automatic escalation to the Augur tier-2 hub.
    # When enabled, high/critical alerts from ``auto_escalate_sources`` are
    # forwarded to Augur (moved to ``escalated``) as soon as they are ingested,
    # without waiting for an analyst to hit the escalate endpoint.
    auto_escalate_enabled: bool = True
    auto_escalate_sources: list[str] = ["wazuh"]
    # Minimum seconds between auto-escalation attempts for the same alert record.
    auto_escalate_dedupe_seconds: int = 3600

    # Alert lifecycle / deduplication
    # Two alerts with the same dedupe key within this many seconds collapse
    # into a single open record (occurrence_count incremented) instead of
    # creating a new row -- bounds the alert table against hot/fan-out noise.
    dedupe_window_seconds: int = 3600
    # Secret that the Augur reverse webhook must present (X-ThreatPulse-Token)
    # so external callbacks can transition TP alerts. Empty = callbacks disabled.
    augur_callback_token: str = ""

    # Augur tier-2 escalation hand-off (structured EscalationPackage, Phase 7).
    # Delivered to Augur's dedicated endpoint with X-API-Key auth instead of
    # the routine 'augur' webhook channel (which already receives every alert).
    augur_escalation_url: str = ""
    augur_integration_key: str = ""
    # Optional X-Tenant-ID header for multi-tenant Augur deployments.
    augur_tenant_id: str = ""
    augur_escalation_timeout: float = 10.0
    augur_escalation_retries: int = 2
    # Best-effort context (UEBA alerts, related alerts) attached to packages.
    escalation_context_enabled: bool = True
    # Reconcile sweep (ops checklist 1.5): cross-check escalated/in_augur
    # alerts against Augur's escalation lookup and repair missed callbacks.
    escalation_reconcile_interval_seconds: int = 300
    augur_escalation_lookup_timeout: float = 10.0
    ueba_service_url: str = "http://ueba-service:8000"

    # SOC Reporting (docs/REPORTING.md): per-alert reports + daily digest.
    # The batch loop polls on this interval and generates the previous UTC
    # day's digest once the day flips (and once at startup).
    report_batch_interval_seconds: int = 900

    # Needs-attention filter (UI item 3): which Tier-1 alerts the console flags
    # without a click-through. Aging thresholds are in TP's own terms --
    # "past SLA" here means untriaged past the triage window, escalated without
    # an Augur case ever backfilled, reopened, or a recent failed notification.
    attention_untriaged_hours: float = 1.0
    attention_failed_notification_hours: int = 24

    @field_validator(
        "routing_critical_channels",
        "routing_high_channels",
        "routing_medium_channels",
        "routing_low_channels",
        "routing_info_channels",
        "auto_escalate_sources",
        mode="before",
    )
    @classmethod
    def parse_comma_separated(cls, v):
        if isinstance(v, str):
            return [item.strip() for item in v.split(",") if item.strip()]
        return v

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
