from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    OLLAMA_BASE_URL: str = "http://host.docker.internal:11434"
    OLLAMA_MODEL: str = "llama3.2"
    NEO4J_URI: str = "bolt://neo4j:7687"
    NEO4J_USER: str = "neo4j"
    NEO4J_PASSWORD: str
    DATABASE_URL: str
    REDIS_URL: str
    JWT_SECRET: str
    MAX_TOKENS: int = 2048
    TEMPERATURE: float = 0.1

    model_config = {"env_file": ".env", "extra": "ignore"}


settings = Settings()
