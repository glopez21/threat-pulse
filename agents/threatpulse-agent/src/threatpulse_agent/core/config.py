"""Configuration management for threatpulse-agent."""

import os
from pathlib import Path
from typing import Any


def load_config(config_path: str = "") -> dict[str, Any]:
    """Load configuration from YAML file or environment variables."""
    config: dict[str, Any] = {}

    yaml_path = Path(config_path) if config_path else Path("/etc/threatpulse-agent/config.yaml")
    if yaml_path.exists():
        try:
            import yaml
            with open(yaml_path) as f:
                config.update(yaml.safe_load(f) or {})
        except Exception:
            pass

    config.setdefault("api_url", os.getenv("THREATPULSE_API_URL", "http://localhost/api/siem"))
    config.setdefault("token", os.getenv("THREATPULSE_TOKEN", ""))
    config.setdefault("source", os.getenv("THREATPULSE_SOURCE", ""))
    config.setdefault("log_dir", os.getenv("THREATPULSE_LOG_DIR", "/var/log"))
    config.setdefault("interval", int(os.getenv("THREATPULSE_INTERVAL", "30")))
    config.setdefault("tls_verify", os.getenv("THREATPULSE_TLS_VERIFY", "true").lower() == "true")
    config.setdefault("rate_limit", int(os.getenv("THREATPULSE_RATE_LIMIT", "100")))

    return config
