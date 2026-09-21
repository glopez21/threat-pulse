"""Side-bus observation endpoints (internal verification lane)."""

from __future__ import annotations

from fastapi import APIRouter, Request

from app.core.config import settings
from app.services.bridge import SideBus
from app.services.normalizer import KIND_BY_CHANNEL

router = APIRouter(prefix="/api/sidebus", tags=["sidebus"])


def _bus(request: Request) -> SideBus:
    return request.app.state.sidebus


@router.get("/coverage")
async def coverage(request: Request) -> dict:
    bus = _bus(request)
    snapshot = bus.coverage.snapshot()
    snapshot["health"] = {
        "redis": bus.redis_ok,
        "kafka": bus.kafka_ok,
        "connected": bus.redis_ok and bus.kafka_ok,
    }
    return snapshot


@router.get("/topics")
async def topics() -> dict:
    return {
        "prefix": settings.TOPIC_PREFIX,
        "channel_to_kind": KIND_BY_CHANNEL,
        "topics": [
            f"{settings.TOPIC_PREFIX}.{kind}" for kind in sorted(set(KIND_BY_CHANNEL.values()))
        ],
    }
