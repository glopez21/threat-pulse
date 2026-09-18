"""
Unit tests for the alerting service.
"""

import pytest
from app.channels.base import BaseChannel
from app.channels.discord import DiscordChannel
from app.channels.email import EmailChannel
from app.channels.pagerduty import PagerDutyChannel
from app.channels.slack import SlackChannel
from app.channels.telegram import TelegramChannel
from app.schemas.alerts import AlertEvent, SeverityLevel


class _ConcreteChannel(BaseChannel):
    """Test harness: BaseChannel is abstract, so these tests use a stub."""

    def _format_message_impl(self, alert):
        return {}

    async def _send_impl(self, payload):
        return True


class TestAlertEvent:
    """Tests for AlertEvent schema."""

    def test_create_alert_event(self):
        """Test creating an alert event."""
        alert = AlertEvent(
            title="Test Alert", message="Test message", severity=SeverityLevel.HIGH, source="test"
        )

        assert alert.title == "Test Alert"
        assert alert.message == "Test message"
        assert alert.severity == SeverityLevel.HIGH
        assert alert.source == "test"

    def test_alert_event_with_metadata(self):
        """Test alert event with metadata."""
        alert = AlertEvent(
            title="Test Alert",
            message="Test message",
            severity=SeverityLevel.CRITICAL,
            source="test",
            metadata={"source_ip": "192.168.1.1", "mitre_techniques": ["T1059", "T1055"]},
        )

        assert alert.metadata["source_ip"] == "192.168.1.1"
        assert len(alert.metadata["mitre_techniques"]) == 2


class TestEmailChannel:
    """Tests for EmailChannel."""

    def test_create_email_channel(self):
        """Test creating an email channel."""
        channel = EmailChannel(
            config={
                "smtp_host": "smtp.example.com",
                "smtp_port": 587,
                "from_email": "alerts@example.com",
                "recipients": ["admin@example.com"],
            }
        )

        assert channel.smtp_host == "smtp.example.com"
        assert channel.smtp_port == 587
        assert "admin@example.com" in channel.recipients

    def test_format_message(self):
        """Test message formatting."""
        channel = EmailChannel()
        alert = AlertEvent(
            title="Test Alert",
            message="Test message body",
            severity=SeverityLevel.HIGH,
            source="test",
        )

        msg = channel.format_message(alert)

        assert "Test Alert" in msg.title
        assert msg.body == "Test message body"
        assert msg.severity == "high"

    def test_build_plain_text(self):
        """Test plain text email body."""
        channel = EmailChannel()
        text = channel._build_plain_text(
            title="Test", body="Message", source="test", severity="high"
        )

        assert "Test" in text
        assert "Message" in text
        assert "HIGH" in text


class TestSlackChannel:
    """Tests for SlackChannel."""

    def test_create_slack_channel(self):
        """Test creating a Slack channel."""
        channel = SlackChannel(
            config={"webhook_url": "https://hooks.slack.com/test", "username": "Test Bot"}
        )

        assert channel.webhook_url == "https://hooks.slack.com/test"
        assert channel.username == "Test Bot"

    def test_severity_to_color(self):
        """Test severity color mapping."""
        channel = SlackChannel()

        assert channel._severity_to_color("critical") == "#dc2626"
        assert channel._severity_to_color("high") == "#ea580c"
        assert channel._severity_to_color("medium") == "#ca8a04"
        assert channel._severity_to_color("low") == "#16a34a"
        assert channel._severity_to_color("info") == "#2563eb"

    def test_format_message(self):
        """Test Slack message formatting."""
        channel = SlackChannel(config={"webhook_url": "https://hooks.slack.com/test"})

        alert = AlertEvent(
            title="Test Alert", message="Test message", severity=SeverityLevel.HIGH, source="test"
        )

        payload = channel._format_message_impl(alert)

        assert "username" in payload
        assert "attachments" in payload
        assert len(payload["attachments"]) == 1


class TestDiscordChannel:
    """Tests for DiscordChannel."""

    def test_create_discord_channel(self):
        """Test creating a Discord channel."""
        channel = DiscordChannel(config={"webhook_url": "https://discord.com/api/webhooks/test"})

        assert channel.webhook_url == "https://discord.com/api/webhooks/test"

    def test_severity_to_color(self):
        """Test severity color mapping."""
        channel = DiscordChannel()

        # Colors are in hex format for Discord
        assert channel._severity_to_color("critical") == 0xDC2626
        assert channel._severity_to_color("high") == 0xEA580C

    def test_format_message(self):
        """Test Discord message formatting."""
        channel = DiscordChannel(config={"webhook_url": "https://discord.com/api/webhooks/test"})

        alert = AlertEvent(
            title="Test Alert", message="Test message", severity=SeverityLevel.MEDIUM, source="test"
        )

        payload = channel._format_message_impl(alert)

        assert "username" in payload
        assert "embeds" in payload
        assert len(payload["embeds"]) == 1
        embed = payload["embeds"][0]
        assert embed["color"] == 0xCA8A04  # medium color


class TestTelegramChannel:
    """Tests for TelegramChannel."""

    def test_create_telegram_channel(self):
        """Test creating a Telegram channel."""
        channel = TelegramChannel(
            config={"bot_token": "123456:ABC-DEF", "chat_id": "-1001234567890"}
        )

        assert channel.bot_token == "123456:ABC-DEF"
        assert channel.chat_id == "-1001234567890"
        assert "123456:ABC-DEF" in channel.api_url

    def test_severity_emoji(self):
        """Test severity emoji mapping."""
        channel = TelegramChannel()

        assert channel._severity_emoji("critical") == "🔴"
        assert channel._severity_emoji("high") == "🟠"
        assert channel._severity_emoji("medium") == "🟡"

    def test_escape_html(self):
        """Test HTML escaping."""
        channel = TelegramChannel()

        escaped = channel._escape_html("<script>alert('xss')</script>")
        assert "<" not in escaped
        assert ">" not in escaped
        assert "&lt;" in escaped


class TestPagerDutyChannel:
    """Tests for PagerDutyChannel."""

    def test_create_pagerduty_channel(self):
        """Test creating a PagerDuty channel."""
        channel = PagerDutyChannel(config={"integration_key": "test-integration-key"})

        assert channel.integration_key == "test-integration-key"
        assert channel.api_url == "https://events.pagerduty.com/v2/enqueue"

    def test_map_severity(self):
        """Test severity mapping to PagerDuty."""
        channel = PagerDutyChannel()

        assert channel._map_severity("critical") == "critical"
        assert channel._map_severity("high") == "high"
        assert channel._map_severity("medium") == "error"
        assert channel._map_severity("low") == "warning"
        assert channel._map_severity("info") == "info"

    def test_format_message(self):
        """Test PagerDuty message formatting."""
        channel = PagerDutyChannel(config={"integration_key": "test-key"})

        alert = AlertEvent(
            title="Test Alert", message="Test message", severity=SeverityLevel.HIGH, source="test"
        )

        payload = channel._format_message_impl(alert)

        assert payload["routing_key"] == "test-key"
        assert payload["event_action"] == "trigger"
        assert "payload" in payload
        assert payload["payload"]["summary"] == "[HIGH] Test Alert"


class TestBaseChannel:
    """Tests for BaseChannel."""

    def test_rate_limiting(self):
        """Token-bucket: a burst of `burst_max` passes, then it throttles."""
        channel = _ConcreteChannel(rate_limit=60)

        # burst_max (10) rapid sends pass...
        for _ in range(10):
            assert channel._check_rate_limit()

        # ...and the 11th is rate limited
        assert not channel._check_rate_limit()

    def test_rate_limiting_disabled(self):
        """Test rate limiting when disabled."""
        channel = _ConcreteChannel(rate_limit=0)

        # Should always succeed when rate_limit is 0
        assert channel._check_rate_limit()
        assert channel._check_rate_limit()

    def test_severity_emoji(self):
        """Test severity emoji mapping."""
        channel = _ConcreteChannel()

        assert channel._format_severity_emoji("critical") == "🔴"
        assert channel._format_severity_emoji("high") == "🟠"
        assert channel._format_severity_emoji("unknown") == "🔵"


class TestWebhookAugurLinkage:
    """Tests for the Augur webhook payload carrying the ThreatPulse alert id.

    This is the linkage that lets Augur resolve a TP alert and issue reverse
    callbacks to /api/v1/webhooks/augur (which requires a numeric alert_id).
    """

    def _webhook(self):
        from app.channels.webhook import WebhookChannel

        return WebhookChannel(config={"url": "http://augur-test/", "enabled": True})

    def test_payload_exposes_tp_alert_id_when_present(self):
        from app.schemas.alerts import AlertEvent

        channel = self._webhook()
        alert = AlertEvent(
            title="sshd brute force",
            message="brute force detected",
            severity=SeverityLevel.HIGH,
            source="wazuh",
            source_ip="127.0.0.1",
            alert_id="159102",
            metadata={"rule_id": "5763"},
        )
        payload = channel._format_message_impl(alert)
        assert payload["payload"]["metadata"]["tp_alert_id"] == "159102"
        assert payload["payload"]["alert_id"] == "159102"
        assert payload["payload"]["metadata"]["rule_id"] == "5763"

    def test_payload_omits_alert_id_when_absent(self):
        from app.schemas.alerts import AlertEvent

        channel = self._webhook()
        alert = AlertEvent(
            title="no id yet",
            message="message",
            severity=SeverityLevel.MEDIUM,
            source="wazuh",
            metadata={"rule_id": "5551"},
        )
        payload = channel._format_message_impl(alert)
        assert "tp_alert_id" not in payload["payload"].get("metadata", {})
        assert "alert_id" not in payload["payload"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
