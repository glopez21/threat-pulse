from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.database import init_db, close_db
from app.api.v1 import rules, alerts, statistics, events


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    from app.services.correlation_engine import engine as corr_engine

    corr_engine.start_redis_listener()
    yield
    corr_engine.stop_redis_listener()
    await close_db()


app = FastAPI(
    title="Correlation Service",
    description="Alert correlation engine for ThreatPulse. Analyzes event streams for multi-step attack patterns using threshold, sequence, and aggregation rules mapped to MITRE ATT&CK.",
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

app.include_router(rules.router, prefix="/api/v1/rules", tags=["correlation-rules"])
app.include_router(alerts.router, prefix="/api/v1/alerts", tags=["correlation-alerts"])
app.include_router(statistics.router, prefix="/api/v1/statistics", tags=["correlation-statistics"])
app.include_router(events.router, prefix="/api/v1/events", tags=["correlation-events"])


@app.get("/")
async def root():
    return {"message": "Correlation Service API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "correlation"}
