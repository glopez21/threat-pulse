"""
Email notification channel using SMTP.

Sends formatted email notifications with HTML support.
"""

import html
import logging
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from typing import Any

import aiosmtplib

from app.channels.base import BaseChannel
from app.schemas.alerts import AlertEvent

logger = logging.getLogger(__name__)


class EmailChannel(BaseChannel):
    """
    Email notification channel.

    Sends alerts via SMTP with both plain text and HTML formatting.

    Configuration options:
        - smtp_host: SMTP server hostname
        - smtp_port: SMTP port (default 587)
        - smtp_user: Authentication username
        - smtp_password: Authentication password
        - from_email: Sender email address
        - from_name: Sender display name
        - recipients: List of recipient email addresses
        - use_tls: Use TLS encryption (default True)
    """

    name = "email"

    def __init__(self, config: dict[str, Any] | None = None, **kwargs):
        """
        Initialize email channel.

        Args:
            config: Email configuration dictionary
            **kwargs: Additional arguments passed to BaseChannel
        """
        super().__init__(config=config, **kwargs)

        # SMTP settings
        self.smtp_host = self.config.get("smtp_host", "localhost")
        self.smtp_port = self.config.get("smtp_port", 587)
        self.smtp_user = self.config.get("smtp_user", "")
        self.smtp_password = self.config.get("smtp_password", "")
        self.from_email = self.config.get("from_email", "alerts@localhost")
        self.from_name = self.config.get("from_name", "ThreatPulse Alerts")
        self.recipients: list[str] = self.config.get("recipients", [])
        self.use_tls = self.config.get("use_tls", True)

    def _build_plain_text(self, title: str, body: str, source: str, severity: str) -> str:
        """
        Build plain text email body.

        Args:
            title: Email subject
            body: Alert message body
            source: Source system name
            severity: Alert severity

        Returns:
            Plain text email content
        """
        return f"""
ThreatPulse Security Alert
==========================

[{severity.upper()}] {title}

{body}

---
Source: {source}
Severity: {severity.upper()}

---
This alert was sent by ThreatPulse Alerting Service.
""".strip()

    def _build_html(self, title: str, body: str, source: str, severity: str, metadata: dict) -> str:
        """
        Build HTML email body with styling.

        Args:
            title: Email subject
            body: Alert message body
            source: Source system name
            severity: Alert severity
            metadata: Additional alert metadata

        Returns:
            HTML email content
        """
        # Severity color mapping
        severity_colors = {
            "critical": "#dc2626",
            "high": "#ea580c",
            "medium": "#ca8a04",
            "low": "#16a34a",
            "info": "#2563eb",
        }
        color = severity_colors.get(severity.lower(), "#6b7280")

        # Build metadata table rows
        metadata_rows = ""
        if metadata:
            for key, value in metadata.items():
                if key not in ["timestamp", "mitre_techniques", "event_count"]:
                    metadata_rows += f"<tr><td><strong>{key}:</strong></td><td>{html.escape(str(value))}</td></tr>"  # noqa: E501

        # MITRE techniques
        mitre_row = ""
        if metadata.get("mitre_techniques"):
            techniques = ", ".join(metadata["mitre_techniques"])
            mitre_row = f"<tr><td><strong>MITRE ATT&CK:</strong></td><td>{html.escape(techniques)}</td></tr>"  # noqa: E501

        return f"""
<!DOCTYPE html>
<html>
<head>
    <meta charset="utf-8">
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; line-height: 1.6; color: #333; }}
        .container {{ max-width: 600px; margin: 0 auto; padding: 20px; }}
        .header {{ background: {color}; color: white; padding: 20px; border-radius: 8px 8px 0 0; }}
        .header h1 {{ margin: 0; font-size: 24px; }}
        .severity {{ font-size: 14px; opacity: 0.9; text-transform: uppercase; }}
        .content {{ background: #f9fafb; padding: 20px; border: 1px solid #e5e7eb; }}
        .message {{ background: white; padding: 15px; border-radius: 4px; margin-bottom: 15px; }}
        .metadata {{ background: white; padding: 15px; border-radius: 4px; font-size: 14px; }}
        .metadata table {{ width: 100%; border-collapse: collapse; }}
        .metadata td {{ padding: 8px 0; border-bottom: 1px solid #f3f4f6; }}
        .footer {{ background: #f3f4f6; padding: 15px 20px; border-radius: 0 0 8px 8px; font-size: 12px; color: #6b7280; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="severity">ThreatPulse Security Alert</div>
            <h1>{html.escape(title)}</h1>
        </div>
        <div class="content">
            <div class="message">
                <p>{html.escape(body)}</p>
            </div>
            <div class="metadata">
                <table>
                    <tr><td><strong>Severity:</strong></td><td>{severity.upper()}</td></tr>
                    <tr><td><strong>Source:</strong></td><td>{html.escape(source)}</td></tr>
                    {mitre_row}
                    {metadata_rows}
                </table>
            </div>
        </div>
        <div class="footer">
            This alert was generated by ThreatPulse Alerting Service.
        </div>
    </div>
</body>
</html>
""".strip()

    def _format_message_impl(self, alert: AlertEvent) -> MIMEMultipart:
        """
        Format alert as an email message.

        Args:
            alert: Alert event to format

        Returns:
            MIMEMultipart email message ready to send
        """
        severity = alert.severity.value if hasattr(alert.severity, "value") else alert.severity

        # Create message
        msg = MIMEMultipart("alternative")
        msg["Subject"] = f"[{severity.upper()}] ThreatPulse: {alert.title}"
        msg["From"] = f"{self.from_name} <{self.from_email}>"
        msg["To"] = ", ".join(self.recipients)

        # Add plain text and HTML parts
        plain_text = self._build_plain_text(alert.title, alert.message, alert.source, severity)
        html_content = self._build_html(
            alert.title, alert.message, alert.source, severity, alert.metadata
        )

        msg.attach(MIMEText(plain_text, "plain"))
        msg.attach(MIMEText(html_content, "html"))

        return msg

    async def _send_async(self, message: MIMEMultipart) -> bool:
        """
        Send email asynchronously via SMTP.

        Args:
            message: Email message to send

        Returns:
            True if sent successfully
        """
        try:
            if self.use_tls:
                await aiosmtplib.send(
                    message,
                    hostname=self.smtp_host,
                    port=self.smtp_port,
                    username=self.smtp_user,
                    password=self.smtp_password,
                    start_tls=True,
                    timeout=30,
                )
            else:
                await aiosmtplib.send(
                    message,
                    hostname=self.smtp_host,
                    port=self.smtp_port,
                    username=self.smtp_user,
                    password=self.smtp_password,
                    timeout=30,
                )
            return True
        except Exception as e:
            logger.error(f"[email] SMTP error: {e}")
            return False

    def _send_impl(self, message: MIMEMultipart) -> bool:
        """
        Synchronous wrapper for async send.

        Note: In FastAPI, this should be called with asyncio.run() or
        within an async context.

        Args:
            message: Email message to send

        Returns:
            True if sent successfully
        """
        import asyncio

        try:
            return asyncio.run(self._send_async(message))
        except Exception as e:
            logger.error(f"[email] Error: {e}")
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
            message = self._format_message_impl(alert)
            return await self._send_async(message)
        except Exception as e:
            logger.error(f"[email] Error sending alert: {e}")
            return False
