from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ThreatPulse Network Graph"
    debug: bool = False
    api_prefix: str = "/api/v1"
    redis_url: str = "redis://redis:6379"
    neo4j_uri: str = "bolt://neo4j:7687"
    neo4j_user: str = "neo4j"
    neo4j_password: str = "threatpulse123"
    redis_channel_siem_events: str = "siem:events"
    redis_channel_threatintel_hits: str = "threatintel:hits"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
