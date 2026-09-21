"""ThreatPulse Kafka side-bus service entrypoint."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.api.v1.sidebus import router as sidebus_router
from app.core.config import settings
from app.services.bridge import SideBus
from app.services.coverage import Coverage

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    sidebus = SideBus(settings, Coverage())
    await sidebus.start()
    app.state.sidebus = sidebus
    yield
    await sidebus.stop()


app = FastAPI(
    title="ThreatPulse Kafka Side Bus",
    description="Kafka-first normalized event bus mirroring the Redis spine (Phase 0.4).",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(sidebus_router)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "kafka-bridge"}
