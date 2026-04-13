from pydantic_settings import BaseSettings
from typing import Optional


class Settings(BaseSettings):
    app_name: str = "Security Orchestrator"
    version: str = "1.0.0"
    database_url: Optional[str] = None
    redis_url: str = "redis://localhost:6379"
    jwt_secret: str = "supersecretjwtkey123"
    ollama_host: str = "http://localhost:11434"
    debug: bool = False

    class Config:
        env_file = ".env"


settings = Settings()
