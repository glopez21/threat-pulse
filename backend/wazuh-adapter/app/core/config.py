from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    # Wazuh API (manager) — reachable over the wazuh_default docker network
    WAZUH_API_URL: str = "https://wazuh-wazuh.manager-1:55000"
    WAZUH_API_USER: str = "wazuh-wui"
    WAZUH_API_PASSWORD: str = ""

    # Wazuh indexer (OpenSearch) — reachable over the wazuh_default docker network
    WAZUH_INDEXER_URL: str = "https://wazuh-wazuh.indexer-1:9200"
    WAZUH_INDEXER_USER: str = "admin"
    WAZUH_INDEXER_PASSWORD: str = ""
    WAZUH_ALERTS_INDEX: str = "wazuh-alerts-4.x-*"

    # Deep-dive dashboard link surfaced on the EDR page (empty => hidden)
    WAZUH_DASHBOARD_URL: str = ""

    # ThreatPulse alerting bridge
    REDIS_URL: str = "redis://redis:6379"
    ALERT_CHANNEL: str = "alert:new"
    CURSOR_KEY: str = "wazuh:adapter:last_poll"

    # Collection tuning
    POLL_INTERVAL_SECONDS: int = 60
    MIN_ALERT_LEVEL: int = 7
    LOOKBACK_START_SECONDS: int = 300
    REQUEST_TIMEOUT: int = 20
    EDR_CACHE_TTL_SECONDS: int = 30

    # TLS for wazuh endpoints (self-signed certs in the stack)
    VERIFY_TLS: bool = False

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
