from typing import cast

import httpx

from tools.base import BaseTool


class BlockIOC(BaseTool):
    name = "block_ioc"
    description = "Block an IOC (IP, domain, hash) on the firewall or blocking system"
    parameters = {
        "type": "object",
        "properties": {
            "indicator": {
                "type": "string",
                "description": "The indicator to block (IP, domain, hash)",
            },
            "indicator_type": {
                "type": "string",
                "description": "Type of indicator: ip, domain, hash",
                "enum": ["ip", "domain", "hash"],
            },
            "reason": {
                "type": "string",
                "description": "Reason for blocking",
            },
            "duration": {
                "type": "string",
                "description": "Duration to block for (e.g. 24h, 7d, permanent)",
                "default": "24h",
            },
        },
        "required": ["indicator", "indicator_type", "reason"],
    }
    requires_confirmation = True

    async def execute(self, **params) -> dict:
        indicator = params.get("indicator", "")
        indicator_type = params.get("indicator_type", "")
        reason = params.get("reason", "")
        duration = params.get("duration", "24h")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "http://security-orchestrator:8000/api/v1/block",
                    json={
                        "indicator": indicator,
                        "type": indicator_type,
                        "reason": reason,
                        "duration": duration,
                    },
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {
                "error": f"blocking service returned {e.response.status_code}",
                "indicator": indicator,
            }
        except httpx.RequestError as e:
            return {"error": f"blocking service unreachable: {e}", "indicator": indicator}


class IsolateHost(BaseTool):
    name = "isolate_host"
    description = "Isolate a host from the network to contain a threat"
    parameters = {
        "type": "object",
        "properties": {
            "hostname": {
                "type": "string",
                "description": "Hostname or IP of the host to isolate",
            },
            "reason": {
                "type": "string",
                "description": "Reason for isolation",
            },
        },
        "required": ["hostname", "reason"],
    }
    requires_confirmation = True

    async def execute(self, **params) -> dict:
        hostname = params.get("hostname", "")
        reason = params.get("reason", "")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "http://security-orchestrator:8000/api/v1/isolate",
                    json={"hostname": hostname, "reason": reason},
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {
                "error": f"isolation service returned {e.response.status_code}",
                "hostname": hostname,
            }
        except httpx.RequestError as e:
            return {"error": f"isolation service unreachable: {e}", "hostname": hostname}


class DisableUser(BaseTool):
    name = "disable_user"
    description = "Disable a user account to prevent further access"
    parameters = {
        "type": "object",
        "properties": {
            "username": {
                "type": "string",
                "description": "Username to disable",
            },
            "reason": {
                "type": "string",
                "description": "Reason for disabling the account",
            },
        },
        "required": ["username", "reason"],
    }
    requires_confirmation = True

    async def execute(self, **params) -> dict:
        username = params.get("username", "")
        reason = params.get("reason", "")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    "http://auth-service:8000/api/v1/users/disable",
                    json={"username": username, "reason": reason},
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {
                "error": f"auth service returned {e.response.status_code}",
                "username": username,
            }
        except httpx.RequestError as e:
            return {"error": f"auth service unreachable: {e}", "username": username}
