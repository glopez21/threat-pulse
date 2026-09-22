"""
ThreatPulse Alerting Service

Multi-channel notification service for security alerts.
Supports Email, Slack, Discord, Telegram, and PagerDuty.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, text

from app.api.v1 import alerts, channels, notifications, reports, webhooks
from app.channels import channel_registry, create_channel_from_config
from app.config import settings
from app.database import async_session_factory, close_db, init_db
from app.models.alert import ChannelConfig
from app.models.report import ReportRecord  # noqa: F401  (registers table in init_db)
from app.subscriber import alert_subscriber

# Configure logging
logging.basicConfig(
    level=logging.DEBUG if settings.debug else logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """
    Application lifespan manager.

    Handles startup and shutdown tasks:
    - Initialize database
    - Load channel configurations from database
    - Start Redis subscriber
    - Cleanup on shutdown
    """
    # Startup
    logger.info(f"Starting {settings.app_name}...")

    # Initialize database tables
    try:
        await init_db()
        logger.info("Database initialized")
    except Exception as e:
        logger.error(f"Failed to initialize database: {e}")

    # Ensure new schema columns exist (non-destructive)
    try:
        from app.database import engine as _engine

        async with _engine.begin() as conn:
            # Alert analyst workflow columns
            await conn.execute(text("""
                    ALTER TABLE alerting_alerts
                        ADD COLUMN IF NOT EXISTS status VARCHAR(20) DEFAULT 'open',
                        ADD COLUMN IF NOT EXISTS analyst VARCHAR(100),
                        ADD COLUMN IF NOT EXISTS analyst_notes TEXT,
                        ADD COLUMN IF NOT EXISTS analyzed_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS forwarded_to_augur BOOLEAN DEFAULT FALSE,
                        ADD COLUMN IF NOT EXISTS augur_forwarded_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS dedupe_key VARCHAR(500),
                        ADD COLUMN IF NOT EXISTS occurrence_count INTEGER DEFAULT 1,
                        ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS last_seen_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS assigned_to VARCHAR(100),
                        ADD COLUMN IF NOT EXISTS assigned_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS escalation_id VARCHAR(200),
                        ADD COLUMN IF NOT EXISTS augur_case_id VARCHAR(200),
                        ADD COLUMN IF NOT EXISTS augur_case_url VARCHAR(500),
                        ADD COLUMN IF NOT EXISTS closed_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS deferred_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS deferred_to VARCHAR(50),
                        ADD COLUMN IF NOT EXISTS triaged_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS false_positive BOOLEAN NOT NULL DEFAULT FALSE;
                    """))
        await conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_alerting_alerts_dedupe_key "
                "ON alerting_alerts (dedupe_key)"
            )
        )
        logger.info("Schema ensured for alerting_alerts")
    except Exception as e:
        logger.warning(f"Could not ensure schema for alerting_alerts: {e}")

    # Load channel configurations from database
    try:
        await load_channel_configs()
    except Exception as e:
        logger.warning(f"Could not load channel configs: {e}")

    # Start Redis subscriber
    try:
        await alert_subscriber.start()
        logger.info("Redis subscriber started")
    except Exception as e:
        logger.warning(f"Could not start Redis subscriber: {e}")

    # Start escalation reconcile sweep (ops checklist 1.5)
    try:
        from app.services.escalation_reconcile import start_escalation_reconcile

        start_escalation_reconcile()
    except Exception as e:
        logger.warning(f"Could not start escalation reconcile sweep: {e}")

    # Start nightly reporting batch (docs/REPORTING.md)
    try:
        from app.services.reporting import start_reporting_batch

        start_reporting_batch()
    except Exception as e:
        logger.warning(f"Could not start reporting batch: {e}")

    logger.info(f"{settings.app_name} started successfully")

    yield

    # Shutdown
    logger.info("Shutting down...")

    # Stop Redis subscriber
    try:
        await alert_subscriber.stop()
    except Exception as e:
        logger.error(f"Error stopping Redis subscriber: {e}")

    # Stop escalation reconcile sweep
    try:
        from app.services.escalation_reconcile import stop_escalation_reconcile

        stop_escalation_reconcile()
    except Exception as e:
        logger.error(f"Error stopping escalation reconcile sweep: {e}")

    # Stop reporting batch
    try:
        from app.services.reporting import stop_reporting_batch

        stop_reporting_batch()
    except Exception as e:
        logger.error(f"Error stopping reporting batch: {e}")

    # Close database connections
    try:
        await close_db()
    except Exception as e:
        logger.error(f"Error closing database: {e}")

    logger.info("Shutdown complete")


async def load_channel_configs():
    """
    Load channel configurations from database into the registry.

    Called on startup to restore channel state.
    """
    async with async_session_factory() as session:
        result = await session.execute(select(ChannelConfig).where(ChannelConfig.enabled))
        configs = result.scalars().all()

        for config in configs:
            channel = create_channel_from_config(
                config.channel_type,
                {
                    "config": config.config,
                    "enabled": config.enabled,
                    "severity_min": config.severity_min,
                },
            )

            if channel:
                channel_registry.register_channel(config.name, channel)
                logger.debug(f"Loaded channel config: {config.name}")


# Create FastAPI application
from app.metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title=settings.app_name,
    description="""
    ThreatPulse Alerting Service provides multi-channel notifications
    for security alerts. Supports Email, Slack, Discord, Telegram,
    and PagerDuty with severity-based routing.

    ## Features

    - **Multi-channel notifications**: Send alerts to multiple channels simultaneously
    - **Severity-based routing**: Automatic channel selection based on severity
    - **Rate limiting**: Per-channel rate limiting to prevent notification spam
    - **Redis integration**: Subscribe to alerts from other ThreatPulse services
    - **Configuration API**: Manage channel configurations via REST API
    """,
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

setup_metrics(app)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API routes
app.include_router(
    alerts.router,
    prefix=settings.api_prefix,
)
app.include_router(
    channels.router,
    prefix=settings.api_prefix,
)
app.include_router(
    notifications.router,
    prefix=settings.api_prefix,
)
app.include_router(
    webhooks.router,
    prefix=settings.api_prefix,
)
app.include_router(
    reports.router,
    prefix=settings.api_prefix,
)


@app.get("/")
async def root():
    """
    Root endpoint returning service information.
    """
    return {
        "service": settings.app_name,
        "version": "1.0.0",
        "status": "running",
        "docs": "/docs",
    }


@app.get("/health")
async def health_check():
    """
    Health check endpoint for load balancers and monitoring.
    """
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
    )
