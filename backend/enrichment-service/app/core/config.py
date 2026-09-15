from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://threatpulse:threatpulse123@localhost:5432/threatpulse"
    REDIS_URL: str = "redis://localhost:6379"
    JWT_SECRET: str = "dev-secret-key-change-in-production"
    ENABLE_GEOIP: bool = True
    ENABLE_DNS: bool = True
    ENABLE_THREAT_INTEL: bool = True
    DNS_TIMEOUT: int = 2
    CACHE_TTL: int = 3600
    GEOIP_DB_PATH: str = "/app/data/GeoLite2-City.mmdb"
    IPINFO_TOKEN: str = ""

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
