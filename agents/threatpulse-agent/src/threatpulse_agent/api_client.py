"""HTTP client for forwarding logs to ThreatPulse SIEM API with retry logic."""

import asyncio
import logging
from typing import Any

import httpx

logger = logging.getLogger(__name__)


class ThreatPulseAPIClient:
    """Resilient HTTP client for the ThreatPulse SIEM API."""

    def __init__(
        self,
        api_url: str,
        token: str = "",
        tls_verify: bool = True,
        rate_limit: int = 100,
        timeout: float = 30.0,
    ):
        self.api_url = api_url.rstrip("/")
        self.token = token
        self.timeout = timeout
        self.semaphore = asyncio.Semaphore(rate_limit)
        self.client = httpx.AsyncClient(
            verify=tls_verify,
            timeout=httpx.Timeout(timeout, connect=10.0),
            headers=self._headers(),
        )

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "User-Agent": "threatpulse-agent/2.0"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    async def _request(
        self, method: str, path: str, json_data: dict | None = None
    ) -> httpx.Response:
        url = f"{self.api_url}{path}"
        for attempt in range(4):
            async with self.semaphore:
                try:
                    resp = await self.client.request(method, url, json=json_data)
                    if resp.status_code == 429:
                        wait = 2**attempt * 2
                        logger.warning("Rate limited, backing off %ds", wait)
                        await asyncio.sleep(wait)
                        continue
                    if resp.status_code >= 500 and attempt < 3:
                        wait = 2**attempt
                        logger.warning("Server error %d, retrying in %ds", resp.status_code, wait)
                        await asyncio.sleep(wait)
                        continue
                    return resp
                except httpx.RequestError as e:
                    if attempt < 3:
                        wait = 2**attempt
                        logger.warning("Connection error: %s, retrying in %ds", e, wait)
                        await asyncio.sleep(wait)
                        continue
                    raise
        raise RuntimeError(f"Request failed after 4 attempts: {method} {path}")

    async def send_batch(self, entries: list[dict[str, Any]]) -> int:
        if not entries:
            return 0
        try:
            resp = await self._request("POST", "/api/v1/logs/batch", {"logs": entries[:1000]})
            if resp.is_success:
                result = resp.json()
                return int(result.get("ingested", len(entries)))
            logger.error("Batch send failed: %d %s", resp.status_code, resp.text[:200])
            return 0
        except Exception as e:
            logger.error("Batch send error: %s", e)
            return 0

    async def check_health(self) -> bool:
        try:
            resp = await self._request("GET", "/health")
            return resp.status_code == 200
        except Exception:
            return False

    async def send_heartbeat(self, auth_url: str) -> bool:
        try:
            resp = await self._request(
                "POST", f"{auth_url}/agents/heartbeat" if "://" in auth_url else "/agents/heartbeat"
            )
            return resp.status_code == 200
        except Exception as e:
            logger.warning("Heartbeat failed: %s", e)
            return False

    async def close(self):
        await self.client.aclose()
