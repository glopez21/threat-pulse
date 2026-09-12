from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from app.api.v1 import alerts, dashboard, logs, rules, webhooks
from app.core.config import settings
from app.core.database import close_db, engine, init_db
from app.services.rule_catalog import ensure_seed_rules
from app.services.syslog_listener import SyslogListener
from app.services.timescale import prepare_timescale

_syslog_listener = SyslogListener()


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    ensure_seed_rules()
    # Ensure new schema columns exist (non-destructive)
    try:
        async with engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    ALTER TABLE alerts
                        ADD COLUMN IF NOT EXISTS analyst VARCHAR(100),
                        ADD COLUMN IF NOT EXISTS analyst_notes TEXT,
                        ADD COLUMN IF NOT EXISTS analyzed_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS forwarded_to_augur BOOLEAN DEFAULT FALSE,
                        ADD COLUMN IF NOT EXISTS augur_forwarded_at TIMESTAMPTZ;
                    """
                )
            )
    except Exception as e:
        print(f"Warning: could not ensure schema for siem alerts: {e}")
    await prepare_timescale(engine, retention_days=settings.LOG_RETENTION_DAYS)
    await _syslog_listener.start()
    yield
    await _syslog_listener.stop()
    await close_db()


from app.metrics import setup_metrics

app = FastAPI(
    title="SIEM System",
    description="Security Information and Event Management System",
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

app.include_router(logs.router, prefix="/api/v1/logs", tags=["logs"])
app.include_router(webhooks.router, prefix="/api/v1/webhooks", tags=["webhooks"])
app.include_router(alerts.router, prefix="/api/v1/alerts", tags=["alerts"])
app.include_router(rules.router, prefix="/api/v1/rules", tags=["rules"])
app.include_router(dashboard.router, prefix="/api/v1/dashboard", tags=["dashboard"])


@app.get("/")
async def root():
    return {"message": "SIEM System API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "siem"}
