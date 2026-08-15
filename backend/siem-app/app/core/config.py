from pydantic_settings import SettingsConfigDict, BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/siemdb"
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

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
settings = Settings()
