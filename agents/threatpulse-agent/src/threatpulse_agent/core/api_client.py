"""HTTP client for forwarding logs to ThreatPulse SIEM API."""

import asyncio
import logging
from datetime import datetime, timezone
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class ThreatPulseAPIClient:
    """Client for sending logs and telemetry to the ThreatPulse SIEM API."""

    def __init__(
        self,
        api_url: str,
        token: str = "",
        tls_verify: bool = True,
        rate_limit: int = 100,
    ):
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.semaphore = asyncio.Semaphore(rate_limit)
        self.client = httpx.AsyncClient(
            verify=tls_verify,
            timeout=30.0,
            headers=self._headers(),
        )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def send_log(self, entry: dict[str, Any]) -> bool:
        """Send a single log entry to the SIEM API."""
        async with self.semaphore:
            try:
                resp = await self.client.post(f"{self.api_url}/api/v1/logs", json=entry)
                if resp.status_code == 429:
                    logger.warning("Rate limited, backing off")
                    await asyncio.sleep(5)
                    return False
                resp.raise_for_status()
                return True
            except httpx.HTTPStatusError as e:
                logger.error("API error %s: %s", e.response.status_code, e.response.text)
                return False
            except httpx.RequestError as e:
                logger.error("Connection error: %s", e)
                return False

    async def send_batch(self, entries: list[dict[str, Any]]) -> int:
        """Send a batch of log entries. Returns count ingested."""
        if not entries:
            return 0
        async with self.semaphore:
            try:
                resp = await self.client.post(
                    f"{self.api_url}/api/v1/logs/batch",
                    json={"logs": entries[:1000]},
                )
                if resp.status_code == 429:
                    logger.warning("Rate limited on batch")
                    await asyncio.sleep(5)
                    return 0
                resp.raise_for_status()
                result = resp.json()
                return result.get("ingested", 0)
            except httpx.HTTPStatusError as e:
                logger.error("Batch API error %s: %s", e.response.status_code, e.response.text)
                return 0
            except httpx.RequestError as e:
                logger.error("Batch connection error: %s", e)
                return 0

    async def check_health(self) -> bool:
        """Check if the API is reachable."""
        try:
            resp = await self.client.get(f"{self.api_url}/health", timeout=10.0)
            return resp.status_code == 200
        except Exception:
            return False

    async def send_heartbeat(self, auth_url: str) -> bool:
        """Send heartbeat to the auth service to update last_seen and status."""
        try:
            resp = await self.client.post(f"{auth_url}/agents/heartbeat", timeout=10.0)
            return resp.status_code == 200
        except httpx.RequestError as e:
            logger.warning("Heartbeat failed: %s", e)
            return False
        except Exception as e:
            logger.warning("Heartbeat error: %s", e)
            return False

    async def close(self):
        await self.client.aclose()
