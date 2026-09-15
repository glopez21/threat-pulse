"""News Intel Service Configuration."""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ThreatPulse News Intelligence Service"
    debug: bool = False
    api_prefix: str = "/api/v1"
    database_url: str = "postgresql+asyncpg://threatpulse:threatpulse123@postgres:5432/threatpulse"
    db_pool_size: int = 10
    db_max_overflow: int = 20
    jwt_secret: str = "supersecretjwtkey123"
    jwt_algorithm: str = "HS256"
    jwt_expiration_hours: int = 24
    scrape_interval_minutes: int = 60

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
