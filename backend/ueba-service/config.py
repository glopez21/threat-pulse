from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    REDIS_URL: str = "redis://localhost:6379/0"
    DATABASE_URL: str = "postgresql+asyncpg://user:pass@localhost:5432/ueba"
    JWT_SECRET: str = "change-me-in-production"
    SCORE_THRESHOLD_LOW: float = 0.3
    SCORE_THRESHOLD_MEDIUM: float = 0.6
    SCORE_THRESHOLD_HIGH: float = 0.8
    BASELINE_DAYS: int = 30
    RETRAIN_INTERVAL_HOURS: int = 1

    model_config = {"env_prefix": "UEBA_"}


settings = Settings()
