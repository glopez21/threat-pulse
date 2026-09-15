import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.enrich import router as enrich_router
from app.core.config import settings
from app.core.database import close_db, init_db
from app.services.enrichment_subscriber import enrichment_subscriber

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info(f"Starting {settings.app_name}...")
    await init_db()
    await enrichment_subscriber.start()
    yield
    await enrichment_subscriber.stop()
    await close_db()
    logger.info("Shutdown complete")


app = FastAPI(
    title=settings.app_name,
    description="Threat intelligence enrichment from multiple sources with async PostgreSQL persistence.",  # noqa: E501
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(enrich_router)


@app.get("/")
async def root():
    return {"service": settings.app_name, "status": "running", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "threat-intel"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000)
