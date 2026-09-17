from typing import cast

import httpx

from tools.base import BaseTool


class NotifyAnalyst(BaseTool):
    name = "notify_analyst"
    description = (
        "Send a notification to a human SOC analyst with findings or request for assistance"
    )
    parameters = {
        "type": "object",
        "properties": {
            "message": {
                "type": "string",
                "description": "The notification message to send",
            },
            "severity": {
                "type": "string",
                "description": "Severity level of the notification",
                "enum": ["info", "low", "medium", "high", "critical"],
                "default": "medium",
            },
            "channel": {
                "type": "string",
                "description": "Notification channel to use",
                "default": "slack",
            },
        },
        "required": ["message"],
    }
    requires_confirmation = False

    async def execute(self, **params) -> dict:
        message = params.get("message", "")
        severity = params.get("severity", "medium")
        channel = params.get("channel", "slack")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "http://alerting-service:8000/api/v1/alerts/",
                    json={
                        "title": f"SOC Agent Notification [{severity}]",
                        "message": message,
                        "severity": severity,
                        "source": "soc-agent",
                        "channels": [channel],
                    },
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {"error": f"alerting service returned {e.response.status_code}"}
        except httpx.RequestError as e:
            return {"error": f"alerting service unreachable: {e}"}
