from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    DATABASE_URL: str = "postgresql://postgres:postgres@localhost:5432/vulndb"
    SCAN_TIMEOUT: int = 300
    MAX_CONCURRENT_SCANS: int = 5
    SECRET_KEY: str = "dev-secret-key"
    ALGORITHM: str = "HS256"

    class Config:
        env_file = ".env"


settings = Settings()
