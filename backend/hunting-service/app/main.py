"""ThreatPulse Threat Hunting Service — Sigma/YARA, MITRE ATT&CK, hunt sessions."""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import hunts, mitre, sigma_rules, yara_rules
from app.config import settings
from app.database import close_db, init_db

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"Starting {settings.app_name}...")
    try:
        await init_db()
        logger.info("Database initialized")
    except Exception as e:
        logger.error(f"Database init failed: {e}")
    yield
    try:
        await close_db()
    except Exception as e:
        logger.error(f"Error closing database: {e}")
    logger.info("Shutdown complete")


app = FastAPI(
    title=settings.app_name,
    description="Proactive threat hunting with Sigma rules, YARA rules, MITRE ATT&CK mapping, and hunt session management.",  # noqa: E501
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(hunts.router, prefix=settings.api_prefix)
app.include_router(sigma_rules.router, prefix=settings.api_prefix)
app.include_router(yara_rules.router, prefix=settings.api_prefix)
app.include_router(mitre.router, prefix=settings.api_prefix)


@app.get("/")
async def root():
    return {"service": settings.app_name, "version": "1.0.0", "status": "running", "docs": "/docs"}


@app.get("/health")
async def health_check():
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=settings.debug)
