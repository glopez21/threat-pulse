from typing import cast

import httpx

from tools.base import BaseTool


class GetIncident(BaseTool):
    name = "get_incident"
    description = "Retrieve incident details from the incident response platform"
    parameters = {
        "type": "object",
        "properties": {
            "incident_id": {
                "type": "string",
                "description": "ID of the incident to retrieve",
            },
        },
        "required": ["incident_id"],
    }
    requires_confirmation = False

    async def execute(self, **params) -> dict:
        incident_id = params.get("incident_id", "")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    f"http://incident-response:8000/api/v1/incidents/{incident_id}",
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {
                "error": f"incident-response service returned {e.response.status_code}",
                "incident_id": incident_id,
            }
        except httpx.RequestError as e:
            return {
                "error": f"incident-response service unreachable: {e}",
                "incident_id": incident_id,
            }


class UpdateIncident(BaseTool):
    name = "update_incident"
    description = (
        "Update an incident's status, severity, or notes in the incident response platform"
    )
    parameters = {
        "type": "object",
        "properties": {
            "incident_id": {
                "type": "string",
                "description": "ID of the incident to update",
            },
            "status": {
                "type": "string",
                "description": "New status for the incident",
                "enum": ["new", "investigating", "contained", "eradicated", "recovered", "closed"],
            },
            "severity": {
                "type": "string",
                "description": "New severity level",
                "enum": ["low", "medium", "high", "critical"],
            },
            "notes": {
                "type": "string",
                "description": "Additional notes to append to the incident",
            },
        },
        "required": ["incident_id"],
    }
    requires_confirmation = False

    async def execute(self, **params) -> dict:
        incident_id = params.get("incident_id", "")
        status = params.get("status")
        severity = params.get("severity")
        notes = params.get("notes")
        try:
            body = {}
            if status:
                body["status"] = status
            if severity:
                body["severity"] = severity
            if notes:
                body["notes"] = notes
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.patch(
                    f"http://incident-response:8000/api/v1/incidents/{incident_id}",
                    json=body,
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {
                "error": f"incident-response service returned {e.response.status_code}",
                "incident_id": incident_id,
            }
        except httpx.RequestError as e:
            return {
                "error": f"incident-response service unreachable: {e}",
                "incident_id": incident_id,
            }
