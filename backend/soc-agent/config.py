from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "ThreatPulse SOC Agent"
    debug: bool = False
    api_prefix: str = "/api/v1"

    ollama_base_url: str = "http://host.docker.internal:11434"
    ollama_model: str = "llama3.2"

    redis_url: str = "redis://redis:6379"
    database_url: str = "postgresql+asyncpg://threatpulse:threatpulse123@postgres:5432/threatpulse"
    jwt_secret: str = "supersecretjwtkey123"
    jwt_algorithm: str = "HS256"

    agent_max_turns: int = 20
    agent_confirmation_actions: list[str] = ["block_ioc", "isolate_host", "disable_user"]

    redis_channel_siem_events: str = "siem:events"

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
