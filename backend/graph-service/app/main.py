import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.graph import router as graph_router
from app.api.v1.ingestion import router as ingestion_router
from app.core.config import settings
from app.services.graph_builder import graph_builder

logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Starting %s...", settings.app_name)
    await graph_builder.start()
    yield
    await graph_builder.stop()
    logger.info("Shutdown complete")


from app.metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title=settings.app_name,
    description="Real-time network graph built from SIEM events and threat intelligence data.",
    version="1.0.0",
    lifespan=lifespan,
)

setup_metrics(app)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(graph_router)
app.include_router(ingestion_router)


@app.get("/")
async def root():
    return {"service": settings.app_name, "status": "running", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "graph-service"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8000)
