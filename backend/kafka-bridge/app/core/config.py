"""Side-bus configuration.

The side-bus mirrors the ThreatPulse Redis pub/sub spine into a Kafka-first
normalized event bus (OPERATIONS_STRATEGY.md Phase 0.4) without touching the
spine itself.  Every knobs below is overridable via environment variables.
"""

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    KAFKA_BROKER: str = "kafka:9092"
    REDIS_URL: str = "redis://redis:6379"
    TOPIC_PREFIX: str = "tp.sidebus"
    CONSUMER_GROUP: str = "kafka-bridge-lens"

    # Redis spine channels the side-bus mirrors (one Kafka topic per channel).
    CHANNELS: list[str] = [
        "alert:new",
        "correlation:alerts",
        "threatintel:hits",
        "ueba:alerts",
    ]

    RECONNECT_DELAY_SECONDS: float = 5.0


settings = Settings()
