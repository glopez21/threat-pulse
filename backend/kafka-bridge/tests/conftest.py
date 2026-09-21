"""Shared test fixtures."""

import pytest


@pytest.fixture
def wazuh_payload():
    """Shape produced by the wazuh-adapter mapper (mirrors live build_alert)."""
    return {
        "title": "Multiple SSH authentication failures",
        "message": "Multiple SSH authentication failures | 5x in 60s | wazuh level 10 on victim3",
        "severity": "high",
        "source": "wazuh",
        "source_ip": "203.0.113.7",
        "user": "victim3",
        "metadata": {
            "rule_id": "5758",
            "rule_level": 10,
            "rule_groups": ["authentication_failed", "ssh"],
            "mitre": [{"id": "T1110"}],
            "agent_id": "006",
            "agent_name": "victim3",
            "event_count": 5,
            "wazuh_alert_ids": ["abc", "def"],
            "collection_window_seconds": 60,
        },
        "event_count": 5,
    }
