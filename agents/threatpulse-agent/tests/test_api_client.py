"""Tests for ThreatPulseAPIClient."""

import pytest


@pytest.mark.asyncio
async def test_headers():
    from threatpulse_agent.api_client import ThreatPulseAPIClient

    client = ThreatPulseAPIClient("http://test/api/siem", token="test-token")
    assert client.client.headers["Authorization"] == "Bearer test-token"
    assert client.client.headers["Content-Type"] == "application/json"
    await client.close()


@pytest.mark.asyncio
async def test_no_token():
    from threatpulse_agent.api_client import ThreatPulseAPIClient

    client = ThreatPulseAPIClient("http://test/api/siem")
    assert "Authorization" not in client.client.headers
    await client.close()


@pytest.mark.asyncio
async def test_check_health_fails_gracefully():
    from threatpulse_agent.api_client import ThreatPulseAPIClient

    client = ThreatPulseAPIClient("http://nonexistent.invalid/api/siem")
    healthy = await client.check_health()
    assert healthy is False
    await client.close()
