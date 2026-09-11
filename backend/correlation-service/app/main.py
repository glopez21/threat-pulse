from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.database import init_db, close_db, engine
from app.core.middleware import register_middleware
from app.api.v1 import rules, alerts, statistics, events, enrich, enforce
from sqlalchemy import text


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    # Ensure new schema columns exist (non-destructive)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    ALTER TABLE correlation_alerts
                        ADD COLUMN IF NOT EXISTS analyst VARCHAR(100),
                        ADD COLUMN IF NOT EXISTS analyst_notes TEXT,
                        ADD COLUMN IF NOT EXISTS analyzed_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS forwarded_to_augur BOOLEAN DEFAULT FALSE,
                        ADD COLUMN IF NOT EXISTS augur_forwarded_at TIMESTAMPTZ;
                    """
                )
            )
    except Exception as e:
        print(f"Warning: could not ensure schema for correlation_alerts: {e}")
    from app.services.correlation_engine import engine as corr_engine
    from app.services.enrichment import enricher

    corr_engine.start_redis_listener(enricher=enricher)
    yield
    corr_engine.stop_redis_listener()
    await close_db()


from app.metrics import setup_metrics

app = FastAPI(
    title="Correlation Service",
    description="Alert correlation engine for ThreatPulse. Analyzes event streams for multi-step attack patterns using threshold, sequence, and aggregation rules mapped to MITRE ATT&CK.",
    version="2.0.0",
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

register_middleware(app)

app.include_router(rules.router, prefix="/api/v1/rules", tags=["correlation-rules"])
app.include_router(alerts.router, prefix="/api/v1/alerts", tags=["correlation-alerts"])
app.include_router(statistics.router, prefix="/api/v1/statistics", tags=["correlation-statistics"])
app.include_router(events.router, prefix="/api/v1/events", tags=["correlation-events"])
app.include_router(enrich.router, prefix="/api/v1", tags=["enrichment"])
app.include_router(enforce.router, prefix="/api/v1", tags=["enforcement"])


@app.get("/")
async def root():
    return {"message": "Correlation Service API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "correlation"}
