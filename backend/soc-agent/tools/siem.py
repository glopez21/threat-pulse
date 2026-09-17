from typing import Any, cast

import httpx

from tools.base import BaseTool


class QuerySIEM(BaseTool):
    name = "query_siem"
    description = "Execute a structured query against the SIEM to find matching events"
    parameters = {
        "type": "object",
        "properties": {
            "query": {
                "type": "string",
                "description": "SIEM query string (e.g. source_ip=10.0.0.1 AND severity=high)",
            },
            "time_range": {
                "type": "string",
                "description": "Time range for the query (e.g. last_1h, last_24h)",
                "default": "last_24h",
            },
        },
        "required": ["query"],
    }
    requires_confirmation = False

    async def execute(self, **params) -> dict:
        query = params.get("query", "")
        time_range = params.get("time_range", "last_24h")
        try:
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    "http://siem-app:8000/api/v1/logs/search",
                    params={"q": query, "time_range": time_range},
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {"error": f"SIEM service returned {e.response.status_code}", "query": query}
        except httpx.RequestError as e:
            return {"error": f"SIEM service unreachable: {e}", "query": query}


class SearchLogs(BaseTool):
    name = "search_logs"
    description = "Search raw log data with full-text search across all log sources"
    parameters = {
        "type": "object",
        "properties": {
            "pattern": {
                "type": "string",
                "description": "Search pattern or keyword to find in logs",
            },
            "source": {
                "type": "string",
                "description": "Log source filter (e.g. firewall, endpoint, server)",
            },
            "limit": {
                "type": "integer",
                "description": "Maximum number of results to return",
                "default": 50,
            },
        },
        "required": ["pattern"],
    }
    requires_confirmation = False

    async def execute(self, **params) -> dict:
        pattern = params.get("pattern", "")
        source = params.get("source", "")
        limit = params.get("limit", 50)
        try:
            query_params: dict[str, Any] = {"q": pattern, "limit": limit}
            if source:
                query_params["source"] = source
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(
                    "http://siem-app:8000/api/v1/logs/search",
                    params=query_params,
                )
                resp.raise_for_status()
                return cast(dict, resp.json())
        except httpx.HTTPStatusError as e:
            return {"error": f"SIEM service returned {e.response.status_code}", "pattern": pattern}
        except httpx.RequestError as e:
            return {"error": f"SIEM service unreachable: {e}", "pattern": pattern}
