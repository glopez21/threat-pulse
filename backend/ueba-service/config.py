from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    REDIS_URL: str = "redis://localhost:6379/0"
    database_url: str = "postgresql+asyncpg://user:pass@localhost:5432/ueba"
    JWT_SECRET: str = "change-me-in-production"
    SCORE_THRESHOLD_LOW: float = 0.3
    SCORE_THRESHOLD_MEDIUM: float = 0.6
    SCORE_THRESHOLD_HIGH: float = 0.8
    BASELINE_DAYS: int = 30
    RETRAIN_INTERVAL_HOURS: int = 1
    # Minimum seconds between raised UEBA alerts for the same (axis, entity, rule),
    # unless the severity escalates past the previously raised alert.
    ALERT_MIN_INTERVAL_SECONDS: int = 600

    model_config = {"extra": "ignore"}


settings = Settings()
