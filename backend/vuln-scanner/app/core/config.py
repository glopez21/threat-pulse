from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    database_url: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/vulndb"
    SCAN_TIMEOUT: int = 300
    MAX_CONCURRENT_SCANS: int = 5
    SECRET_KEY: str = "dev-secret-key"
    ALGORITHM: str = "HS256"
    AUGUR_WEBHOOK_URL: str = (
        "https://augur.4rch3.io/api/v1/event-webhooks/inbound/"
        "2677259ad081b55cc80dc5745913a4f6cb4604e6ab40bd65535af4906967c172"
    )

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


settings = Settings()
