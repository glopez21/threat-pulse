from pydantic_settings import SettingsConfigDict, BaseSettings
from pathlib import Path


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/networkdb"
    PCAP_STORAGE_PATH: Path = Path("/app/pcaps")
    ALERT_THRESHOLD_RATE: int = 100
    SECRET_KEY: str = "dev-secret-key"
    ALGORITHM: str = "HS256"

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
settings = Settings()
