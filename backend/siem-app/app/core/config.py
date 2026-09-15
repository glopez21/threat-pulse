from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/siemdb"
    REDIS_URL: str = "redis://localhost:6379"
    SECRET_KEY: str = "dev-secret-key-change-in-production"
    ALGORITHM: str = "HS256"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    ALERT_WEBHOOK_URL: str = ""
    LOG_RETENTION_DAYS: int = 90
    CORRELATION_CHANNEL: str = "siem:events"
    ALERT_CHANNEL: str = "alert:new"
    WEBHOOK_SECRET: str = ""
    UEBA_SERVICE_URL: str = "http://ueba-service:8000"
    SYSLOG_PORT: int = 5514
    AUGUR_WEBHOOK_URL: str = (
        "https://augur.4rch3.io/api/v1/event-webhooks/inbound/"
        "2677259ad081b55cc80dc5745913a4f6cb4604e6ab40bd65535af4906967c172"
    )

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
