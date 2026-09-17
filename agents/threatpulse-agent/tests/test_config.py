"""Tests for AgentConfig."""

import os
from threatpulse_agent.config import AgentConfig


def test_default_config():
    config = AgentConfig()
    assert config.api_url == "http://localhost/api/siem"
    assert config.interval == 30
    assert config.batch_size == 500
    assert config.max_batches_per_cycle == 10
    assert config.queue_max_depth == 500_000
    assert config.queue_max_retries == 5
    assert "entered promiscuous mode" in config.exclude_patterns_csv
    assert config.tls_verify is True


def test_env_override():
    os.environ["THREATPULSE_API_URL"] = "http://test:8080/api/siem"
    os.environ["THREATPULSE_INTERVAL"] = "60"
    config = AgentConfig()
    assert config.api_url == "http://test:8080/api/siem"
    assert config.interval == 60
    del os.environ["THREATPULSE_API_URL"]
    del os.environ["THREATPULSE_INTERVAL"]


def test_auth_url_default():
    config = AgentConfig(api_url="http://server/api/siem")
    assert config.auth_url == "http://server/api/auth"


def test_auth_url_explicit():
    config = AgentConfig(api_url="http://server/api/siem", auth_url="http://auth:8000")
    assert config.auth_url == "http://auth:8000"


def test_source_defaults_to_hostname():
    import socket

    config = AgentConfig()
    assert config.source == socket.gethostname()
