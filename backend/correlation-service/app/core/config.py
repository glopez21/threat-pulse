from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://threatpulse:threatpulse123@localhost:5432/threatpulse"
    REDIS_URL: str = "redis://localhost:6379"
    JWT_SECRET: str = "dev-secret-key-change-in-production"
    CORRELATION_CHANNEL: str = "siem:events"
    ALERT_CHANNEL: str = "correlation:alerts"
    DEFAULT_TIME_WINDOW: int = 300
    DEFAULT_THRESHOLD: int = 5
    ENABLE_ENRICHMENT: bool = True
    ENABLE_GEOIP: bool = True
    ENABLE_DNS: bool = True
    ENABLE_THREAT_INTEL: bool = True
    DNS_TIMEOUT: int = 2
    CACHE_TTL: int = 3600
    GEOIP_DB_PATH: str = "/app/data/GeoLite2-City.mmdb"
    IPINFO_TOKEN: str = ""
    AUGUR_WEBHOOK_URL: str = (
        "https://augur.4rch3.io/api/v1/event-webhooks/inbound/"
        "2677259ad081b55cc80dc5745913a4f6cb4604e6ab40bd65535af4906967c172"
    )

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
