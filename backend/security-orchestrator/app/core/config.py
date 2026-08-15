from pydantic_settings import SettingsConfigDict, BaseSettings
from typing import Optional


class Settings(BaseSettings):
    app_name: str = "Security Orchestrator"
    version: str = "1.0.0"
    database_url: Optional[str] = None
    redis_url: str = "redis://localhost:6379"
    jwt_secret: str = "supersecretjwtkey123"
    ollama_host: str = "http://localhost:11434"
    debug: bool = False
    automation_data_dir: str = "automation-data"
    workflow_file: str = "orchestrator/workflows/workflows.yaml"
    workflow_poll_seconds: int = 5

    model_config = SettingsConfigDict(env_file=".env")
settings = Settings()
