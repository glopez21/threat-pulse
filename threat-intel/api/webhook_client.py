import os
import asyncio
import httpx
import hmac
import hashlib
import json
from typing import Optional, Any, Callable, Awaitable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class WebhookEvent(str, Enum):
    IOC_CREATED = "ioc.created"
    IOC_UPDATED = "ioc.updated"
    THREAT_DETECTED = "threat.detected"
    ALERT_TRIGGERED = "alert.triggered"
    INCIDENT_CREATED = "incident.created"
    INCIDENT_UPDATED = "incident.updated"
    SCAN_COMPLETED = "scan.completed"
    FEED_STATUS_CHANGED = "feed.status_changed"


@dataclass
class WebhookPayload:
    event: str
    timestamp: str
    data: dict
    source: str = "ThreatPulse"
    version: str = "1.0.0"


class WebhookSender:
    def __init__(self, timeout: int = 10):
        self.timeout = timeout
        self._retry_count = 3
        self._retry_delay = 2

    def _generate_signature(self, payload: str, secret: str) -> str:
        return hmac.new(secret.encode(), payload.encode(), hashlib.sha256).hexdigest()

    async def send(
        self,
        url: str,
        payload: dict,
        secret: Optional[str] = None,
    ) -> bool:
        payload_str = json.dumps(payload, default=str)

        headers = {
            "Content-Type": "application/json",
            "User-Agent": "ThreatPulse-Webhook/1.0",
        }

        if secret:
            headers["X-Webhook-Signature"] = self._generate_signature(payload_str, secret)

        async with httpx.AsyncClient() as client:
            for attempt in range(self._retry_count):
                try:
                    response = await client.post(
                        url,
                        content=payload_str,
                        headers=headers,
                        timeout=self.timeout,
                    )
                    if response.status_code < 500:
                        return 200 <= response.status_code < 300
                except Exception:
                    if attempt < self._retry_count - 1:
                        await asyncio.sleep(self._retry_delay * (attempt + 1))
                    continue
            return False

    async def broadcast(
        self,
        webhooks: list[tuple[str, Optional[str]]],
        event: str,
        data: dict,
    ) -> dict:
        payload = WebhookPayload(
            event=event,
            timestamp=datetime.now().isoformat(),
            data=data,
        ).__dict__

        results = {}
        for url, secret in webhooks:
            success = await self.send(url, payload, secret)
            results[url] = success

        return results


class WebhookHandler:
    def __init__(self):
        self._handlers: dict[str, Callable[[dict], Awaitable[None]]] = {}

    def on(self, event: str):
        def decorator(func: Callable[[dict], Awaitable[None]]):
            self._handlers[event] = func
            return func

        return decorator

    async def handle(self, event: str, data: dict):
        if event in self._handlers:
            await self._handlers[event](data)


webhook_sender = WebhookSender()
webhook_handler = WebhookHandler()
