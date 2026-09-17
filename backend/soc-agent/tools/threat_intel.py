from typing import cast

import httpx

from config import settings
from tools.base import BaseTool


class LookupThreatIntel(BaseTool):
    name = "lookup_threat_intel"
    description = "Look up a threat indicator (IP, domain, hash, URL) in threat intelligence feeds"
    parameters = {
        "type": "object",
        "properties": {
            "indicator": {
                "type": "string",
                "description": "The indicator to look up (IP, domain, hash, URL)",
            },
            "indicator_type": {
                "type": "string",
                "description": "Type of indicator: ip, domain, hash, url",
                "enum": ["ip", "domain", "hash", "url"],
            },
        },
        "required": ["indicator", "indicator_type"],
    }
    requires_confirmation = False

    async def execute(self, **params) -> dict:
        indicator = params.get("indicator", "")
        indicator_type = params.get("indicator_type", "")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.post(
                    f"{settings.api_prefix}/api/v1/enrich",
                    json={"indicator": indicator, "type": indicator_type},
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {
                "error": f"threat-intel service returned {e.response.status_code}",
                "indicator": indicator,
            }
        except httpx.RequestError as e:
            return {"error": f"threat-intel service unreachable: {e}", "indicator": indicator}
