from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/networkdb"
    PCAP_STORAGE_PATH: Path = Path("/app/pcaps")
    ALERT_THRESHOLD_RATE: int = 100
    SECRET_KEY: str = "dev-secret-key"
    ALGORITHM: str = "HS256"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
