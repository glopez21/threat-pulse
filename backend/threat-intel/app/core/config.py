from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ThreatPulse Threat Intelligence"
    debug: bool = False
    api_prefix: str = "/api/v1"
    database_url: str = "postgresql+asyncpg://threatpulse:threatpulse123@postgres:5432/threatpulse"
    redis_url: str = "redis://redis:6379"
    jwt_secret: str = "supersecretjwtkey123"
    jwt_algorithm: str = "HS256"
    jwt_expiration_hours: int = 24

    vt_api_key: str = ""
    abuseipdb_api_key: str = ""
    misp_api_key: str = ""
    misp_url: str = ""
    otx_api_key: str = ""
    threatfox_api_key: str = ""
    hybrid_analysis_api_key: str = ""
    ipinfo_api_key: str = ""

    redis_channel_siem_events: str = "siem:events"
    redis_channel_threatintel_hits: str = "threatintel:hits"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
