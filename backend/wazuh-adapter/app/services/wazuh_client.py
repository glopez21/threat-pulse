"""Async client for the Wazuh manager REST API (port 55000)."""

import asyncio
import logging
import time

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)

TOKEN_TTL_SECONDS = 25 * 60


class WazuhAPIClient:
    def __init__(self):
        self._token: str | None = None
        self._token_at: float = 0.0
        self._lock = asyncio.Lock()

    async def _credentials_token(self) -> str:
        async with self._lock:
            if self._token and (time.monotonic() - self._token_at) < TOKEN_TTL_SECONDS:
                return self._token
            async with httpx.AsyncClient(verify=settings.VERIFY_TLS) as client:
                resp = await client.post(
                    f"{settings.WAZUH_API_URL}/security/user/authenticate",
                    headers={"Content-Type": "application/json"},
                    json={
                        "username": settings.WAZUH_API_USER,
                        "password": settings.WAZUH_API_PASSWORD,
                    },
                    timeout=settings.REQUEST_TIMEOUT,
                )
                resp.raise_for_status()
                data = resp.json().get("data") or {}
                token = data.get("token") or data.get("jwt")
                if not token:
                    raise RuntimeError("Wazuh auth response missing token")
                self._token = token
                self._token_at = time.monotonic()
                return token

    async def _request(self, method: str, path: str, params: dict | None = None):
        token = await self._credentials_token()
        async with httpx.AsyncClient(verify=settings.VERIFY_TLS) as client:
            resp = await client.request(
                method,
                f"{settings.WAZUH_API_URL}{path}",
                params=params,
                headers={"Authorization": f"Bearer {token}"},
                timeout=settings.REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            return resp.json().get("data")

    async def agents_summary(self) -> dict:
        """Counts of agents per status (total/active/disconnected/...)."""
        try:
            data = await self._request("GET", "/agents/summary")
            return data or {}
        except Exception as e:
            logger.warning("agents_summary failed: %s", e)
            return {}

    async def agents(self, limit: int = 100) -> list[dict]:
        """List registered agents with id/name/status/os selection."""
        try:
            data = await self._request(
                "GET",
                "/agents",
                params={
                    "offset": 0,
                    "limit": limit,
                    "select": "id,name,status,ip,os.name,os.version,lastKeepAlive,node_name",
                },
            )
            return (data or {}).get("affected_items") or []
        except Exception as e:
            logger.warning("agents list failed: %s", e)
            return []


wazuh_api = WazuhAPIClient()