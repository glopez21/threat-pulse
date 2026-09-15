from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import enrich
from app.core.database import close_db, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await close_db()


app = FastAPI(
    title="Enrichment Service",
    description="Data enrichment service for ThreatPulse. Provides GeoIP lookup, reverse DNS resolution, and threat intelligence correlation.",  # noqa: E501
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

app.include_router(enrich.router, prefix="/api/v1", tags=["enrichment"])


@app.get("/")
async def root():
    return {"message": "Enrichment Service API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "enrichment"}
