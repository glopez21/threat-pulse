"""
Alerting Service Configuration

Loads configuration from environment variables with sensible defaults.
"""

from pydantic_settings import BaseSettings
from typing import Optional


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
    database_url: str = "postgresql://threatpulse:threatpulse123@postgres:5432/threatpulse"
    db_pool_size: int = 10
    db_max_overflow: int = 20

    # Redis
    redis_url: str = "redis://redis:6379"
    redis_channel_alerts: str = "alert:new"
    redis_channel_correlation: str = "correlation:alerts"
    redis_channel_threatintel: str = "threatintel:hits"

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
    routing_critical_channels: list = ["pagerduty", "slack", "email"]
    routing_high_channels: list = ["slack", "email"]
    routing_medium_channels: list = ["slack"]
    routing_low_channels: list = ["email"]
    routing_info_channels: list = []

    class Config:
        env_file = ".env"
        env_file_encoding = "utf-8"


# Create global settings instance
settings = Settings()
