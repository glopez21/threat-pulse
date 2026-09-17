"""
Redis subscriber for alert events.

Listens to Redis pub/sub channels for incoming alerts from other ThreatPulse services.
"""

import asyncio
import json
import logging
import time

import httpx
import redis.asyncio as redis

from app.config import settings
from app.database import async_session_factory
from app.models.alert import AlertRecord
from app.schemas.alerts import AlertEvent, SeverityLevel
from app.services.alert_router import alert_router
from app.services.escalation import forward_escalation

logger = logging.getLogger(__name__)


class AlertSubscriber:
    """
    Redis pub/sub subscriber for alert events.

    Listens to configured Redis channels and routes received
    alerts through the alert router.

    Channels listened:
    - alert:new - New alerts from SIEM
    - correlation:alerts - Correlation engine alerts
    - threatintel:hits - Threat intelligence hits
    """

    def __init__(self):
        """Initialize the subscriber."""
        self.redis_client: redis.Redis | None = None
        self.pubsub: redis.client.PubSub | None = None
        self._running = False
        self._task: asyncio.Task | None = None
        # dedupe caches: timestamp of last automation/incident per key
        self._automation_recent: dict[str, float] = {}
        self._incident_recent: dict[str, float] = {}
        self._escalation_recent: dict[str, float] = {}
        self._incident_down_warned = False
        self._incident_down_url = ""

    async def connect(self) -> None:
        """
        Connect to Redis.

        Should be called on startup.
        """
        try:
            self.redis_client = redis.from_url(
                settings.redis_url, encoding="utf-8", decode_responses=True
            )
            await self.redis_client.ping()
            logger.info("Connected to Redis for alert subscription")
        except Exception as e:
            logger.error(f"Failed to connect to Redis: {e}")
            raise

    async def disconnect(self) -> None:
        """
        Disconnect from Redis.

        Should be called on shutdown.
        """
        self._running = False

        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass

        if self.pubsub:
            await self.pubsub.close()

        if self.redis_client:
            await self.redis_client.close()

        logger.info("Disconnected from Redis")

    async def _parse_alert(self, data: dict) -> AlertEvent | None:
        """
        Parse raw alert data into an AlertEvent.

        Args:
            data: Raw alert dictionary

        Returns:
            AlertEvent or None if parsing failed
        """
        try:
            # Extract severity (handle both string and enum)
            severity = data.get("severity", "medium")
            if isinstance(severity, str):
                severity = SeverityLevel(severity.lower())

            metadata_raw = data.get("metadata", {})
            if not isinstance(metadata_raw, dict):
                evidence_raw = data.get("evidence", {})
                if isinstance(evidence_raw, list):
                    metadata_raw = {k: v for k, v in evidence_raw if isinstance(k, str)}
                elif isinstance(evidence_raw, dict):
                    metadata_raw = evidence_raw

            title = data.get("title")
            if not title or title == "Untitled Alert":
                rule = data.get("rule_name") or data.get("source")
                msg = data.get("message") or data.get("description") or data.get("detail")
                if rule:
                    title = str(rule).replace("_", " ").title()
                elif msg:
                    title = (
                        str(msg).split(" | ")[0].split(" — ")[0].split(": ")[0].strip()[:120]
                        or "Untitled Alert"
                    )
                else:
                    title = "Untitled Alert"

            return AlertEvent(
                title=title,
                message=data.get("message")
                or data.get("description")
                or data.get("detail")
                or data.get("title", "Untitled Alert"),
                severity=severity,
                source=data.get("source") or data.get("rule_name") or data.get("axis") or "unknown",
                source_ip=data.get("source_ip"),
                user=data.get("user") or data.get("user_id"),
                metadata=metadata_raw,
                alert_id=(
                    str(data.get("id") or data.get("alert_id"))
                    if data.get("id") or data.get("alert_id")
                    else None
                ),
                correlation_id=data.get("correlation_id"),
                mitre_techniques=data.get("mitre_techniques"),
                kill_chain_stage=data.get("kill_chain_stage"),
                event_count=data.get("event_count"),
            )
        except Exception as e:
            logger.error(f"Error parsing alert: {e}")
            return None

    async def _trigger_automation(self, alert) -> None:
        """
        Trigger SOAR automation for high/critical alerts: block the source IP
        (if present) and run the block-malicious-ip workflow, which forwards
        to n8n -> Augur for escalation.

        Best-effort; failures are logged but do not raise.
        """
        try:
            if not alert.source_ip:
                logger.info("No source_ip on alert; skipping automation for %s", alert.title[:50])
                return

            now = time.time()
            if (
                now - self._automation_recent.get(alert.source_ip, 0.0)
                < settings.automation_dedupe_seconds
            ):
                logger.info(
                    "Automation already triggered for IP %s within %ss; skipping",
                    alert.source_ip,
                    settings.automation_dedupe_seconds,
                )
                return
            self._automation_recent[alert.source_ip] = now
            if len(self._automation_recent) > 2000:
                self._automation_recent = {
                    k: v
                    for k, v in self._automation_recent.items()
                    if now - v < settings.automation_dedupe_seconds
                }

            reason = (
                f"{alert.title[:120]} | {alert.message[:200]}"
                if alert.message
                else alert.title[:200]
            )
            context = {
                "ip": alert.source_ip,
                "reason": reason,
                "severity": alert.severity.value,
                "execution_id": f"tp-{alert.alert_id or 'alert'}",
                "event_id": alert.alert_id or alert.source_ip,
            }

            async with httpx.AsyncClient(timeout=15) as client:
                block_resp = await client.post(
                    f"{settings.automation_service_url}/api/v1/automation/actions",
                    json={"action": "block_ip", "data": {**context, "source": "alerting-bridge"}},
                )
                if block_resp.status_code in (200, 201, 202):
                    logger.info(
                        "Automation: blocked IP %s for %s (HTTP %s)",
                        alert.source_ip,
                        alert.title[:50],
                        block_resp.status_code,
                    )
                else:
                    logger.warning(
                        "Automation block_ip failed (HTTP %s): %s",
                        block_resp.status_code,
                        block_resp.text[:200],
                    )

                wf_resp = await client.post(
                    f"{settings.automation_service_url}/api/v1/automation/workflows/run",
                    json={"name": "block-malicious-ip", "context": context},
                )
                if wf_resp.status_code in (200, 201, 202):
                    logger.info(
                        "Automation workflow 'block-malicious-ip' ran for %s (HTTP %s): %s",
                        alert.source_ip,
                        wf_resp.status_code,
                        wf_resp.text[:200],
                    )
                else:
                    logger.warning(
                        "Automation workflow run failed (HTTP %s): %s",
                        wf_resp.status_code,
                        wf_resp.text[:200],
                    )
        except Exception as e:
            logger.error("Error triggering automation: %s", e)

    async def _create_incident(self, alert) -> bool:
        """
        Create an incident in the incident-response service for high/critical alerts.
        """
        min_severity = SeverityLevel(settings.incident_min_severity)
        rank = {
            SeverityLevel.INFO: 0,
            SeverityLevel.LOW: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.HIGH: 3,
            SeverityLevel.CRITICAL: 4,
        }
        if rank.get(alert.severity, 0) < rank.get(min_severity, 3):
            return False
        key = f"{alert.title[:500]}|{alert.source_ip or 'n/a'}|{alert.severity.value}"
        now = time.time()
        if now - self._incident_recent.get(key, 0.0) < settings.incident_dedupe_seconds:
            return False
        try:
            description = alert.message
            if alert.source_ip:
                description += f"\nSource IP: {alert.source_ip}"
            if alert.alert_id:
                description += f"\nSIEM Alert ID: {alert.alert_id}"
            payload = {
                "title": alert.title[:500],
                "description": description,
                "severity": alert.severity.value,
                "source": "alerting-bridge",
            }
            async with httpx.AsyncClient(timeout=10) as client:
                existing = await client.get(
                    f"{settings.incident_service_url}/api/v1/incidents",
                    params={"status": "open", "limit": 200},
                )
                if existing.status_code == 200:
                    for inc in existing.json():
                        if inc.get("title") == alert.title[:500]:
                            logger.info(
                                f"Open incident already exists for alert {alert.alert_id}: {alert.title[:50]}"  # noqa: E501
                            )
                            return False
                resp = await client.post(
                    f"{settings.incident_service_url}/api/v1/incidents",
                    json=payload,
                )
            if resp.status_code in (200, 201):
                self._incident_recent[key] = now
                if len(self._incident_recent) > 2000:
                    self._incident_recent = {
                        k: v
                        for k, v in self._incident_recent.items()
                        if now - v < settings.incident_dedupe_seconds
                    }
                self._incident_down_warned = False
                logger.info(f"Created incident for alert {alert.alert_id}: {alert.title[:50]}")
                return True
            logger.warning(
                f"Failed to create incident (HTTP {resp.status_code}): {resp.text[:200]}"
            )
            return False
        except (httpx.ConnectError, httpx.ConnectTimeout) as e:
            if (
                not self._incident_down_warned
                or settings.incident_service_url != self._incident_down_url
            ):
                logger.warning(
                    "Incident service %s unreachable (%s); incident creation "
                    "will be retried without log spam until it recovers",
                    settings.incident_service_url,
                    e,
                )
                self._incident_down_warned = True
                self._incident_down_url = settings.incident_service_url
            logger.debug("incident creation connect error: %s", e)
            return False
        except Exception as e:
            logger.error(f"Error creating incident: {e}")
            return False

    async def _auto_escalate(self, alert) -> None:
        """
        Escalate high/critical alerts from the configured sources to Augur
        without an analyst: forward the alert as an escalation (which moves it
        to ``escalated``) so Augur's reverse callbacks can drive the case.

        Best-effort; failures are logged but do not raise.
        """
        try:
            if not settings.auto_escalate_enabled:
                return
            sources = settings.auto_escalate_sources or []
            if (alert.source or "").lower() not in [s.lower() for s in sources]:
                return
            if not alert.alert_id:
                logger.info("Auto-escalation skipped: no TP record id on %s", alert.title[:50])
                return
            try:
                alert_pk = int(alert.alert_id)
            except (TypeError, ValueError):
                logger.info("Auto-escalation skipped: non-numeric alert id %r", alert.alert_id)
                return

            now = time.time()
            key = f"escalate:{alert_pk}"
            if now - self._escalation_recent.get(key, 0.0) < settings.auto_escalate_dedupe_seconds:
                return
            self._escalation_recent[key] = now
            if len(self._escalation_recent) > 2000:
                self._escalation_recent = {
                    k: v
                    for k, v in self._escalation_recent.items()
                    if now - v < settings.auto_escalate_dedupe_seconds
                }

            async with async_session_factory() as session:
                record = await session.get(AlertRecord, alert_pk)
                if record is None:
                    return
                ok, error_code, message = await forward_escalation(
                    session,
                    record,
                    notes=(
                        "Auto-escalated by Tier-1 policy "
                        f"(severity {alert.severity.value}, source {alert.source})"
                    ),
                    analyst="tier1-auto",
                )
            if ok:
                logger.info("Auto-escalated alert #%s to Augur: %s", alert_pk, alert.title[:60])
            else:
                logger.info(
                    "Auto-escalation for alert #%s skipped (%s): %s",
                    alert_pk,
                    error_code,
                    message[:120],
                )
        except Exception as e:
            logger.error(f"Error auto-escalating alert: {e}")

    async def _handle_message(self, channel: str, message: str) -> None:
        """
        Handle a received message from a channel.

        Args:
            channel: Redis channel name
            message: Message payload (JSON string)
        """
        try:
            # Parse the message
            data = json.loads(message)

            # Parse into AlertEvent
            alert = await self._parse_alert(data)

            if not alert:
                logger.warning(f"Failed to parse alert from {channel}")
                return

            # Log the source channel
            logger.info(
                f"Received alert from {channel}: {alert.title[:50]}... ({alert.severity.value})"
            )

            # Route the alert
            results = await alert_router.route_alert(alert)

            # Log results
            successful = [name for name, success in results.items() if success]
            failed = [name for name, success in results.items() if not success]

            if successful:
                logger.info(f"Alert sent via: {', '.join(successful)}")
            if failed:
                logger.warning(f"Alert failed via: {', '.join(failed)}")

            if alert.severity in (SeverityLevel.HIGH, SeverityLevel.CRITICAL):
                await self._create_incident(alert)
                await self._trigger_automation(alert)
                await self._auto_escalate(alert)

        except json.JSONDecodeError as e:
            logger.error(f"Invalid JSON in message from {channel}: {e}")
        except Exception as e:
            logger.error(f"Error handling message from {channel}: {e}")

    async def _subscribe(self) -> None:
        """
        Subscribe to Redis channels and listen for messages.
        """
        channels = [
            settings.redis_channel_alerts,
            settings.redis_channel_correlation,
            settings.redis_channel_threatintel,
            settings.redis_channel_ueba,
        ]

        assert self.redis_client is not None
        self.pubsub = self.redis_client.pubsub()

        # Subscribe to channels
        await self.pubsub.subscribe(*channels)

        logger.info(f"Subscribed to channels: {', '.join(channels)}")

        # Listen for messages
        self._running = True

        while self._running:
            try:
                message = await self.pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)

                if message:
                    channel = message.get("channel")
                    data = message.get("data")

                    if channel and data:
                        await self._handle_message(channel, data)

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Error in subscribe loop: {e}")
                await asyncio.sleep(1)

    async def start(self) -> None:
        """
        Start the subscriber in the background.

        Creates a background task that listens for messages.
        """
        if self._task and not self._task.done():
            logger.warning("Subscriber already running")
            return

        await self.connect()
        self._task = asyncio.create_task(self._subscribe())
        logger.info("Alert subscriber started")

    async def stop(self) -> None:
        """
        Stop the subscriber.
        """
        await self.disconnect()
        logger.info("Alert subscriber stopped")


# Global subscriber instance
alert_subscriber = AlertSubscriber()
