"""EDR summary endpoints for the ThreatPulse EDR page.

Serves de-duplicated, consumer-friendly aggregates backed by the Wazuh
manager API (agents) and the indexer (alert volumes/detections). Results are
cached briefly so a busy dashboard doesn't hammer the indexer.
"""

import logging
import time

from fastapi import APIRouter, Query

from app.core.config import settings
from app.services.indexer_client import indexer
from app.services.wazuh_client import wazuh_api

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/wazuh", tags=["wazuh"])

_cache: dict[str, tuple[float, object]] = {}


def _cached(key: str, ttl: int):
    def wrap(fn):
        async def inner(*args, **kwargs):
            now = time.monotonic()
            hit = _cache.get(key)
            if hit and (now - hit[0]) < ttl:
                return hit[1]
            result = await fn(*args, **kwargs)
            _cache[key] = (now, result)
            return result

        return inner

    return wrap


@router.get("/stats")
@_cached("stats", settings.EDR_CACHE_TTL_SECONDS)
async def stats():
    agents_data = await wazuh_api.agents_summary()
    agents_stats = {
        "total": _nested(agents_data, "total"),
        "active": _nested(agents_data, "active"),
        "disconnected": _nested(agents_data, "disconnected"),
        "never_connected": _nested(agents_data, "never_connected"),
        "unconnected": _nested(agents_data, "unconnected"),
    }
    return {
        "agents": agents_stats,
        "alerts_24h": await indexer.stats_24h(),
        "dashboard_url": settings.WAZUH_DASHBOARD_URL or None,
        "source": "wazuh",
    }


@router.get("/agents")
@_cached("agents", settings.EDR_CACHE_TTL_SECONDS)
async def agents(limit: int = Query(100, ge=1, le=500)):
    return {"agents": await wazuh_api.agents(limit=limit)}


@router.get("/recent")
async def recent(
    limit: int = Query(20, ge=1, le=200),
    min_level: int = Query(7, ge=0, le=15),
):
    return {"detections": await indexer.recent(limit=limit, min_level=min_level)}


def _nested(data: dict, key: str):
    item = (data or {}).get(key)
    if isinstance(item, dict):
        return item.get("items", 0)
    return item or 0