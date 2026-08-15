from pydantic_settings import SettingsConfigDict, BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql+asyncpg://threatpulse:threatpulse123@localhost:5432/threatpulse"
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

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")
settings = Settings()
