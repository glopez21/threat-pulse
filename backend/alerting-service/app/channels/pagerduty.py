"""
PagerDuty notification channel using the Events API v2.

Sends alerts as PagerDuty incidents with severity mapping.
"""

import logging
from typing import Any

import httpx

from app.channels.base import BaseChannel
from app.schemas.alerts import AlertEvent, SeverityLevel

logger = logging.getLogger(__name__)


class PagerDutyChannel(BaseChannel):
    """
    PagerDuty notification channel using Events API v2.

    Creates PagerDuty incidents from alerts with:
    - Severity to PagerDuty urgency mapping
    - Custom details from alert metadata
    - Deduplication key based on alert ID

    Configuration options:
        - integration_key: PagerDuty Events API integration key (required)
        - routing_key: Alternative name for integration_key
    """

    name = "pagerduty"

    # Severity to PagerDuty urgency mapping
    SEVERITY_MAP = {
        "critical": "critical",
        "high": "high",
        "medium": "error",
        "low": "warning",
        "info": "info",
    }

    def __init__(self, config: dict[str, Any] | None = None, **kwargs):
        """
        Initialize PagerDuty channel.

        Args:
            config: PagerDuty configuration dictionary
            **kwargs: Additional arguments passed to BaseChannel
        """
        super().__init__(config=config, **kwargs)

        # Get integration key from config (supports both naming conventions)
        self.integration_key = self.config.get(
            "integration_key", self.config.get("routing_key", "")
        )

        self.api_url = "https://events.pagerduty.com/v2/enqueue"

    def _map_severity(self, severity: str) -> str:
        """
        Map ThreatPulse severity to PagerDuty urgency.

        Args:
            severity: ThreatPulse severity level

        Returns:
            PagerDuty urgency level
        """
        return self.SEVERITY_MAP.get(severity.lower(), "info")

    def _format_message_impl(self, alert: AlertEvent) -> dict[str, Any]:
        """
        Format alert as a PagerDuty event payload.

        Creates a PagerDuty event with:
        - Trigger action for new incidents
        - Severity-mapped urgency
        - Rich custom details

        Args:
            alert: Alert event to format

        Returns:
            PagerDuty Events API payload dictionary
        """
        severity = alert.severity.value if hasattr(alert.severity, "value") else alert.severity

        # Build custom details from metadata
        custom_details = {
            "source": alert.source,
            "message": alert.message,
            "severity": severity.upper(),
        }

        # Add optional fields to custom details
        if alert.source_ip:
            custom_details["source_ip"] = alert.source_ip
        if alert.user:
            custom_details["user"] = alert.user
        if alert.metadata.get("mitre_techniques"):
            custom_details["mitre_techniques"] = alert.metadata["mitre_techniques"]
        if alert.metadata.get("event_count"):
            custom_details["event_count"] = alert.metadata["event_count"]
        if alert.metadata.get("kill_chain_stage"):
            custom_details["kill_chain_stage"] = alert.metadata["kill_chain_stage"]

        # Build deduplication key (prevents duplicate incidents)
        dedup_key = f"threatpulse-{alert.source}-{alert.title[:50]}"
        if hasattr(alert, "alert_id") and alert.alert_id:
            dedup_key = f"threatpulse-{alert.alert_id}"

        # Build payload
        payload = {
            "routing_key": self.integration_key,
            "event_action": "trigger",  # Create new incident
            "dedup_key": dedup_key,
            "payload": {
                "summary": f"[{severity.upper()}] {alert.title}",
                "severity": self._map_severity(severity),
                "source": alert.source,
                "timestamp": alert.metadata.get("timestamp", ""),
                "custom_details": custom_details,
            },
            "links": [],
        }

        # Add link to ThreatPulse if URL is available
        if alert.metadata.get("alert_url"):
            payload["links"].append(
                {"href": alert.metadata["alert_url"], "text": "View in ThreatPulse"}
            )

        return payload

    async def _send_async(self, payload: dict[str, Any]) -> bool:
        """
        Send PagerDuty event asynchronously.

        Args:
            payload: PagerDuty Events API payload

        Returns:
            True if sent successfully
        """
        if not self.integration_key:
            logger.error("[pagerduty] No integration key configured")
            return False

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                response = await client.post(
                    self.api_url, json=payload, headers={"Content-Type": "application/json"}
                )

                data = response.json()

                if response.status_code == 202:
                    # Check for deduplication warning
                    if data.get("dedup_key"):
                        logger.info(f"[pagerduty] Event processed, dedup_key={data['dedup_key']}")
                    return True
                else:
                    logger.error(f"[pagerduty] API error: {data.get('message', 'Unknown')}")
                    return False

        except httpx.RequestError as e:
            logger.error(f"[pagerduty] Request error: {e}")
            return False
        except Exception as e:
            logger.error(f"[pagerduty] Unexpected error: {e}")
            return False

    def _send_impl(self, payload: dict[str, Any]) -> bool:
        """
        Synchronous wrapper for async send.

        Args:
            payload: PagerDuty Events API payload

        Returns:
            True if sent successfully
        """
        import asyncio

        try:
            return asyncio.run(self._send_async(payload))
        except Exception as e:
            logger.error(f"[pagerduty] Error: {e}")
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
            return await self._send_async(payload)
        except Exception as e:
            logger.error(f"[pagerduty] Error sending alert: {e}")
            return False

    async def send_resolve(self, dedup_key: str, payload_override: dict | None = None) -> bool:
        """
        Send a PagerDuty resolve event to close an incident.

        Args:
            dedup_key: Deduplication key of the incident to resolve
            payload_override: Optional custom payload overrides

        Returns:
            True if sent successfully
        """
        if not self.integration_key:
            return False

        payload = {
            "routing_key": self.integration_key,
            "event_action": "resolve",
            "dedup_key": dedup_key,
        }

        if payload_override:
            payload.update(payload_override)

        return await self._send_async(payload)

    async def send_acknowledge(self, dedup_key: str, payload_override: dict | None = None) -> bool:
        """
        Send a PagerDuty acknowledge event.

        Args:
            dedup_key: Deduplication key of the incident to acknowledge
            payload_override: Optional custom payload overrides

        Returns:
            True if sent successfully
        """
        if not self.integration_key:
            return False

        payload = {
            "routing_key": self.integration_key,
            "event_action": "acknowledge",
            "dedup_key": dedup_key,
        }

        if payload_override:
            payload.update(payload_override)

        return await self._send_async(payload)

    async def test_async(self) -> bool:
        """
        Test the PagerDuty channel with a test incident.

        Returns:
            True if test succeeded
        """
        test_alert = AlertEvent(
            title="Test Alert from ThreatPulse",
            message="This is a test notification to verify the PagerDuty integration is working correctly.",  # noqa: E501
            severity=SeverityLevel.INFO,
            source="ThreatPulse Alerting Service",
        )
        return await self.send_async(test_alert)
