"""
================================================================================
ALERTS MODULE
================================================================================
Contains alert creation and notification sending functions.
================================================================================
"""

import smtplib
import threading
from datetime import datetime
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText

from database import insert_alert, log_notification
from threats import get_severity_config

from config import EMAIL_CONFIG, SEVERITY_LEVELS, SLACK_CONFIG

# =============================================================================
# ALERT CREATION
# =============================================================================


def create_alert(log_entry, threat, socketio=None):
    """
    Create an alert in the database.

    Args:
        log_entry: Dictionary containing log data
        threat: Dictionary containing threat details
        socketio: SocketIO instance for real-time updates (optional)
    """
    alert_id = insert_alert(
        timestamp=log_entry["timestamp"],
        severity=threat["severity"],
        signature=threat["name"],
        message=threat["description"],
        source_ip=log_entry.get("source_ip", "unknown"),
        source_name=log_entry.get("source", "unknown"),
        raw_log_id=log_entry.get("log_id"),
    )

    # Get severity config for this alert
    severity_config = get_severity_config(threat["severity"])

    # Send notifications if auto-alert is enabled for this severity
    if severity_config.get("auto_alert", False):
        send_notifications(alert_id, threat, log_entry)

    # Emit WebSocket event for real-time updates
    if socketio:
        socketio.emit(
            "new_alert",
            {
                "id": alert_id,
                "severity": threat["severity"],
                "signature": threat["name"],
                "message": threat["description"],
                "timestamp": log_entry["timestamp"],
                "source_ip": log_entry.get("source_ip", "unknown"),
            },
        )

    return alert_id


# =============================================================================
# NOTIFICATIONS
# =============================================================================


def send_notifications(alert_id, threat, log_entry):
    """
    Send alert notifications via configured channels (email, Slack).

    This runs in a background thread to not block the main request.
    """

    def _send():
        # Send email notification
        if EMAIL_CONFIG["enabled"]:
            try:
                send_email_alert(alert_id, threat, log_entry)
                print(f"[*] Email alert sent for alert {alert_id}")
            except Exception as e:
                print(f"[!] Failed to send email: {e}")

        # Send Slack notification
        if SLACK_CONFIG["enabled"]:
            try:
                send_slack_alert(alert_id, threat, log_entry)
                print(f"[*] Slack alert sent for alert {alert_id}")
            except Exception as e:
                print(f"[!] Failed to send Slack message: {e}")

    # Run in background thread
    thread = threading.Thread(target=_send)
    thread.daemon = True
    thread.start()


def send_email_alert(alert_id, threat, log_entry):
    """
    Send alert via email.
    """
    if not EMAIL_CONFIG["enabled"]:
        return

    # Create email message
    msg = MIMEMultipart("alternative")
    msg["Subject"] = f"[{threat['severity'].upper()}] SIEM Alert: {threat['name']}"
    msg["From"] = EMAIL_CONFIG["from_email"]
    msg["To"] = ", ".join(EMAIL_CONFIG["recipients"])

    # Plain text version
    text_content = f"""
SIEM Alert Notification
=======================

Alert ID: {alert_id}
Severity: {threat['severity'].upper()}
Type: {threat['name']}
Description: {threat['description']}

Source IP: {log_entry.get('source_ip', 'unknown')}
Source: {log_entry.get('source', 'unknown')}
Timestamp: {log_entry['timestamp']}

Original Message:
{log_entry.get('message', 'N/A')}

Action Required: {threat.get('action', 'Investigate')}
    """

    # HTML version
    html_content = f"""
    <html>
    <head>
        <style>
            .critical {{ background-color: #ffcccc; }}
            .high {{ background-color: #ffddcc; }}
            .medium {{ background-color: #ffffcc; }}
        </style>
    </head>
    <body>
        <h2>SIEM Alert Notification</h2>
        <table class="{threat['severity']}" style="border-collapse: collapse;">
            <tr><td><b>Alert ID:</b></td><td>{alert_id}</td></tr>
            <tr><td><b>Severity:</b></td><td><span style="color: {SEVERITY_LEVELS.get(threat['severity'], {}).get('color', '#000')}">{threat['severity'].upper()}</span></td></tr>
            <tr><td><b>Type:</b></td><td>{threat['name']}</td></tr>
            <tr><td><b>Description:</b></td><td>{threat['description']}</td></tr>
            <tr><td><b>Source IP:</b></td><td>{log_entry.get('source_ip', 'unknown')}</td></tr>
            <tr><td><b>Timestamp:</b></td><td>{log_entry['timestamp']}</td></tr>
        </table>
        <p><b>Action Required:</b> {threat.get('action', 'Investigate')}</p>
    </body>
    </html>
    """

    msg.attach(MIMEText(text_content, "plain"))
    msg.attach(MIMEText(html_content, "html"))

    # Send email
    with smtplib.SMTP(EMAIL_CONFIG["smtp_server"], EMAIL_CONFIG["smtp_port"]) as server:
        server.starttls()
        server.login(EMAIL_CONFIG["smtp_user"], EMAIL_CONFIG["smtp_password"])
        server.send_message(msg)

    # Log notification
    log_notification(alert_id, "email", ",".join(EMAIL_CONFIG["recipients"]), "sent")


def send_slack_alert(alert_id, threat, log_entry):
    """
    Send alert via Slack webhook.
    """
    if not SLACK_CONFIG["enabled"]:
        return

    import requests

    # Determine color based on severity
    color_map = {
        "critical": "#ff0000",
        "high": "#ff6600",
        "medium": "#ffcc00",
        "low": "#00cc00",
        "info": "#0099ff",
    }

    payload = {
        "channel": SLACK_CONFIG["channel"],
        "username": SLACK_CONFIG["username"],
        "attachments": [
            {
                "color": color_map.get(threat["severity"], "#cccccc"),
                "title": f"SIEM Alert: {threat['name']}",
                "text": threat["description"],
                "fields": [
                    {"title": "Severity", "value": threat["severity"].upper(), "short": True},
                    {
                        "title": "Source IP",
                        "value": log_entry.get("source_ip", "unknown"),
                        "short": True,
                    },
                    {"title": "Timestamp", "value": log_entry["timestamp"], "short": True},
                    {
                        "title": "Action",
                        "value": threat.get("action", "Investigate"),
                        "short": False,
                    },
                ],
                "footer": f"SIEM Alert ID: {alert_id}",
                "ts": int(datetime.now().timestamp()),
            }
        ],
    }

    requests.post(SLACK_CONFIG["webhook_url"], json=payload)

    log_notification(alert_id, "slack", SLACK_CONFIG["channel"], "sent")


# =============================================================================
# CONFIGURATION
# =============================================================================


def update_email_config(config):
    """Update email configuration."""
    EMAIL_CONFIG.update(config)


def update_slack_config(config):
    """Update Slack configuration."""
    SLACK_CONFIG.update(config)


def get_email_config():
    """Get email configuration (without password)."""
    return {
        "enabled": EMAIL_CONFIG["enabled"],
        "smtp_server": EMAIL_CONFIG["smtp_server"],
        "smtp_port": EMAIL_CONFIG["smtp_port"],
        "smtp_user": EMAIL_CONFIG["smtp_user"],
        "from_email": EMAIL_CONFIG["from_email"],
        "recipients": EMAIL_CONFIG["recipients"],
    }


def get_slack_config():
    """Get Slack configuration."""
    return {
        "enabled": SLACK_CONFIG["enabled"],
        "channel": SLACK_CONFIG["channel"],
        "username": SLACK_CONFIG["username"],
    }
