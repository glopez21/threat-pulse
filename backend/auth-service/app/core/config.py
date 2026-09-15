from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    app_name: str = "Auth Service"
    debug: bool = False
    database_url: str = "postgresql+asyncpg://threatpulse:threatpulse123@localhost:5432/threatpulse"
    redis_url: str = "redis://localhost:6379"
    jwt_secret: str = "supersecretjwtkey123"
    jwt_algorithm: str = "HS256"
    jwt_expiration_hours: int = 24

    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")


settings = Settings()
