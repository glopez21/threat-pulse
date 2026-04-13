from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.core.config import settings
from app.api.v1 import anomaly_router, orchestrator_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    yield


app = FastAPI(
    title="Security Orchestrator",
    description="AI-powered security orchestration with anomaly detection",
    version=settings.version,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(anomaly_router, prefix="/api/v1/anomaly", tags=["anomaly"])
app.include_router(
    orchestrator_router, prefix="/api/v1/orchestrator", tags=["orchestrator"]
)


@app.get("/")
async def root():
    return {
        "message": "Security Orchestrator API",
        "version": settings.version,
        "docs": "/docs",
        "endpoints": {
            "anomaly": "/api/v1/anomaly",
            "orchestrator": "/api/v1/orchestrator",
        },
    }


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "security-orchestrator"}
