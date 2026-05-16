from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://threatpulse:threatpulse123@localhost:5432/threatpulse"
    REDIS_URL: str = "redis://localhost:6379"
    JWT_SECRET: str = "dev-secret-key-change-in-production"
    CORRELATION_CHANNEL: str = "siem:events"
    ALERT_CHANNEL: str = "correlation:alerts"
    DEFAULT_TIME_WINDOW: int = 300
    DEFAULT_THRESHOLD: int = 5

    class Config:
        env_file = ".env"
        extra = "ignore"


settings = Settings()
