from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import edr
from app.metrics import setup_metrics
from app.services.collector import collector


@asynccontextmanager
async def lifespan(app: FastAPI):
    collector.start()
    yield
    await collector.stop()


app = FastAPI(
    title="Wazuh Adapter",
    description="Bridges Wazuh detections/agents into ThreatPulse alerting",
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

app.include_router(edr.router)


@app.get("/")
async def root():
    return {"message": "Wazuh Adapter API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "wazuh-adapter"}
