"""Pydantic-based configuration for threatpulse-agent."""

from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class AgentConfig(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="THREATPULSE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    api_url: str = "http://localhost/api/siem"
    auth_url: str = ""
    token: str = ""
    source: str = ""

    log_dir: str = "/var/log"
    interval: int = 30
    batch_size: int = 500
    max_batches_per_cycle: int = 10
    tls_verify: bool = True
    rate_limit: int = 100

    queue_path: str = "/var/lib/threatpulse-agent/queue.db"
    queue_max_retries: int = 5
    queue_max_depth: int = 500_000

    # Comma-separated regex patterns; matching messages are dropped at collect time
    exclude_patterns_csv: str = "entered disabled state,entered promiscuous mode"

    collectors: list[str] = ["file", "journald", "docker"]

    docker_socket: str = "unix:///var/run/docker.sock"
    docker_log_tail: int = 100
    docker_stats_enabled: bool = True

    journald_units: list[str] = ["ssh", "nginx", "docker"]

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"

    def model_post_init(self, __context) -> None:
        if not self.auth_url:
            self.auth_url = self.api_url.replace("/api/siem", "/api/auth")
        if not self.source:
            import socket

            self.source = socket.gethostname()
        self.queue_path = str(Path(self.queue_path).resolve())
