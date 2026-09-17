"""Async client for the Wazuh indexer (OpenSearch REST, port 9200)."""

import logging
from typing import cast

import httpx

from app.core.config import settings

logger = logging.getLogger(__name__)


class IndexerClient:
    def __init__(self):
        self._auth = (settings.WAZUH_INDEXER_USER, settings.WAZUH_INDEXER_PASSWORD)

    async def _search(self, body: dict, size: int | None = None) -> dict:
        url = f"{settings.WAZUH_INDEXER_URL}/{settings.WAZUH_ALERTS_INDEX}/_search"
        async with httpx.AsyncClient(verify=settings.VERIFY_TLS) as client:
            resp = await client.post(
                url,
                auth=self._auth,
                params={"size": size} if size is not None else None,
                json=body,
                timeout=settings.REQUEST_TIMEOUT,
            )
            resp.raise_for_status()
            return cast(dict, resp.json())

    async def alerts_since(self, since_iso: str, size: int = 2000) -> list[dict]:
        """Newest-first hits with a timestamp later than since_iso."""
        body = {
            "size": size,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"timestamp": {"gte": since_iso}}},
                    ]
                }
            },
            "_source": [
                "timestamp",
                "id",
                "agent.id",
                "agent.name",
                "rule.id",
                "rule.level",
                "rule.description",
                "rule.groups",
                "rule.mitre",
                "data.srcip",
            ],
        }
        try:
            data = await self._search(body)
            return data.get("hits", {}).get("hits") or []
        except httpx.HTTPError:
            logger.exception("indexer alerts_since failed")
            raise

    async def stats_24h(self) -> dict:
        """Aggregations over the last 24h for the EDR summary page."""
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"timestamp": {"gte": "now-24h"}}},
                    ]
                }
            },
            "aggs": {
                "by_level": {"terms": {"field": "rule.level", "size": 20, "missing": 0}},
                "by_rule": {"terms": {"field": "rule.id", "size": 8}},
                "by_agent": {"terms": {"field": "agent.name", "size": 8}},
                "critical_24h": {
                    "filter": {"range": {"rule.level": {"gte": 13}}},
                },
            },
        }
        try:
            data = await self._search(body)
            aggs = data.get("aggregations") or {}
            out = {
                "total_24h": sum(
                    (b or {}).get("doc_count") or 0
                    for b in (aggs.get("by_level", {}) or {}).get("buckets") or []
                ),
                "by_level": {
                    str(b.get("key")): b.get("doc_count")
                    for b in (aggs.get("by_level", {}) or {}).get("buckets") or []
                },
                "top_rules": [
                    {"rule": b.get("key"), "count": b.get("doc_count")}
                    for b in (aggs.get("by_rule", {}) or {}).get("buckets") or []
                ],
                "top_agents": [
                    {"agent": b.get("key"), "count": b.get("doc_count")}
                    for b in (aggs.get("by_agent", {}) or {}).get("buckets") or []
                ],
                "critical_24h": (aggs.get("critical_24h") or {}).get("doc_count") or 0,
            }
            return out
        except httpx.HTTPError:
            logger.exception("indexer stats_24h failed")
            return {}

    async def recent(self, limit: int = 20, min_level: int = 7) -> list[dict]:
        """Most recent detections at or above min_level, newest first."""
        body = {
            "size": limit,
            "sort": [{"timestamp": {"order": "desc"}}],
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"timestamp": {"gte": "now-24h"}}},
                        {"range": {"rule.level": {"gte": min_level}}},
                    ]
                }
            },
            "_source": [
                "timestamp",
                "agent.id",
                "agent.name",
                "rule.id",
                "rule.level",
                "rule.description",
                "rule.groups",
                "data.srcip",
            ],
        }
        try:
            data = await self._search(body)
            out = []
            for hit in data.get("hits", {}).get("hits") or []:
                src = hit.get("_source") or {}
                rule = src.get("rule") or {}
                agent = src.get("agent") or {}
                out.append(
                    {
                        "id": hit.get("_id"),
                        "timestamp": src.get("timestamp"),
                        "rule_id": rule.get("id"),
                        "rule_description": rule.get("description"),
                        "level": rule.get("level"),
                        "groups": rule.get("groups"),
                        "agent_id": agent.get("id"),
                        "agent_name": agent.get("name"),
                        "srcip": (src.get("data") or {}).get("srcip"),
                    }
                )
            return out
        except httpx.HTTPError:
            logger.exception("indexer recent failed")
            return []


indexer = IndexerClient()
