"""
Generic webhook notification channel.

POSTs alerts as Augur-compatible event payloads to a configurable
HTTP endpoint. Primarily used to forward ThreatPulse alerts into
Augur's inbound event webhook ingestion.

Payload shape (matches Augur's POST /api/v1/event-webhooks/inbound/{token}):

    {
        "event_type": "threatpulse_alert",
        "severity": "high",
        "source": "<alert source>",
        "agent_id": "threatpulse-alerting",
        "timestamp": "2026-08-21T12:00:00+00:00",
        "title": "...",
        "payload": {...},
        "context": {...},
        "tags": ["threatpulse", "high"]
    }

Configuration options:
    - url: Target endpoint (required)
    - headers: Extra HTTP headers (optional dict)
    - timeout_seconds: Request timeout (default 10)
"""

import logging
from datetime import UTC, datetime
from typing import Any

import httpx

from app.channels.base import BaseChannel
from app.schemas.alerts import AlertEvent, SeverityLevel

logger = logging.getLogger(__name__)


class WebhookChannel(BaseChannel):
    """
    Generic webhook channel delivering Augur-compatible event payloads.

    Severity mapping (ThreatPulse -> Augur): info -> low,
    low/medium/high/critical pass through unchanged.
    """

    name = "webhook"

    def __init__(self, config: dict[str, Any] | None = None, **kwargs):
        """
        Initialize the webhook channel.

        Args:
            config: Webhook configuration dictionary
            **kwargs: Additional arguments passed to BaseChannel
        """
        super().__init__(config=config, **kwargs)

        self.url = self.config.get("url", "")
        self.headers = self.config.get("headers") or {}
        self.timeout_seconds = float(self.config.get("timeout_seconds", 10))

    def _map_severity(self, severity: str) -> str:
        """
        Map a ThreatPulse severity to Augur's accepted set.

        Args:
            severity: ThreatPulse severity string

        Returns:
            One of low | medium | high | critical
        """
        mapping = {
            "info": "low",
            "low": "low",
            "medium": "medium",
            "high": "high",
            "critical": "critical",
        }
        return mapping.get(severity.lower(), "medium")

    def _format_message_impl(self, alert: AlertEvent) -> dict[str, Any]:
        """
        Format an alert as an Augur inbound event payload.

        Args:
            alert: Alert event to format

        Returns:
            JSON-serializable payload dict
        """
        severity = alert.severity.value if hasattr(alert.severity, "value") else str(alert.severity)
        augur_severity = self._map_severity(severity)

        payload: dict[str, Any] = {"message": alert.message}
        for field in (
            "alert_id",
            "correlation_id",
            "mitre_techniques",
            "kill_chain_stage",
            "event_count",
        ):
            value = getattr(alert, field, None)
            if value is not None:
                payload[field] = value

        # Carry the ThreatPulse alert id into the event metadata so Augur's
        # incident layer can resolve it and issue reverse callbacks to
        # TP's /api/v1/webhooks/augur (which requires alert_id).
        meta = dict(alert.metadata or {})
        if alert.alert_id:
            meta.setdefault("tp_alert_id", alert.alert_id)
        if meta:
            payload["metadata"] = meta

        context: dict[str, Any] = {}
        if alert.source_ip:
            context["source_ip"] = alert.source_ip
        if alert.user:
            context["user"] = alert.user

        return {
            "event_type": "threatpulse_alert",
            "severity": augur_severity,
            "source": alert.source or "threatpulse",
            "agent_id": "threatpulse-alerting",
            "timestamp": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f"),
            "title": alert.title[:512],
            "payload": payload,
            "context": context,
            "tags": ["threatpulse", augur_severity],
        }

    async def _send_async(self, payload: dict[str, Any]) -> bool:
        """
        Send the payload to the configured URL asynchronously.

        Args:
            payload: Formatted payload dict

        Returns:
            True if the endpoint accepted the payload (2xx)
        """
        if not self.url:
            logger.error("[webhook] No URL configured")
            return False

        try:
            async with httpx.AsyncClient(timeout=self.timeout_seconds) as client:
                response = await client.post(self.url, json=payload, headers=self.headers)

                if 200 <= response.status_code < 300:
                    return True
                logger.error(
                    f"[webhook] Endpoint error: {response.status_code} - {response.text[:200]}"
                )
                return False

        except httpx.RequestError as e:
            logger.error(f"[webhook] Request error: {e}")
            return False
        except Exception as e:
            logger.error(f"[webhook] Unexpected error: {e}")
            return False

    def _send_impl(self, payload: dict[str, Any]) -> bool:
        """
        Synchronous wrapper for async send.

        Args:
            payload: Formatted payload dict

        Returns:
            True if sent successfully
        """
        import asyncio

        try:
            return asyncio.run(self._send_async(payload))
        except Exception as e:
            logger.error(f"[webhook] Error: {e}")
            return False

    async def send_async(self, alert: AlertEvent) -> bool:
        """
        Async version of send for use in FastAPI routes.

        Args:
            alert: Alert event to send

        Returns:
            True if sent successfully
        """
        if not self.enabled:
            return False

        if not self._check_rate_limit():
            return False

        try:
            payload = self._format_message_impl(alert)
            success = await self._send_async(payload)
            if success:
                logger.info(f"[webhook] Alert forwarded: {alert.title[:50]}...")
            return success
        except Exception as e:
            logger.error(f"[webhook] Error sending alert: {e}")
            return False

    async def test_async(self) -> bool:
        """
        Test the webhook channel with a test event.

        Returns:
            True if test succeeded
        """
        test_alert = AlertEvent(
            title="Test Alert from ThreatPulse",
            message=(
                "This is a test notification to verify the "
                "ThreatPulse -> Augur integration is working correctly."
            ),
            severity=SeverityLevel.INFO,
            source="ThreatPulse Alerting Service",
        )
        return await self.send_async(test_alert)
