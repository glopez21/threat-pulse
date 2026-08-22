"""
ThreatPulse Alerting Service

Multi-channel notification service for security alerts.
Supports Email, Slack, Discord, Telegram, and PagerDuty.
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.config import settings
from app.database import init_db, close_db
from app.subscriber import alert_subscriber
from app.api.v1 import alerts, channels, notifications
from app.channels import channel_registry, create_channel_from_config
from app.database import async_session_factory
from app.models.alert import ChannelConfig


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

    logger.info(f"{settings.app_name} started successfully")

    yield

    # Shutdown
    logger.info("Shutting down...")

    # Stop Redis subscriber
    try:
        await alert_subscriber.stop()
    except Exception as e:
        logger.error(f"Error stopping Redis subscriber: {e}")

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
        result = await session.execute(select(ChannelConfig).where(ChannelConfig.enabled == True))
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


@app.get(f"{settings.api_prefix}/channels/available")
async def get_available_channel_types():
    """
    Get list of available channel types.
    """
    return {
        "channels": [
            {
                "type": "email",
                "name": "Email",
                "description": "Send alerts via SMTP email",
                "config_fields": ["smtp_host", "smtp_port", "from_email", "recipients"],
            },
            {
                "type": "slack",
                "name": "Slack",
                "description": "Send alerts to Slack via webhook",
                "config_fields": ["webhook_url", "username"],
            },
            {
                "type": "discord",
                "name": "Discord",
                "description": "Send alerts to Discord via webhook",
                "config_fields": ["webhook_url", "username"],
            },
            {
                "type": "telegram",
                "name": "Telegram",
                "description": "Send alerts via Telegram Bot API",
                "config_fields": ["bot_token", "chat_id"],
            },
            {
                "type": "pagerduty",
                "name": "PagerDuty",
                "description": "Send alerts as PagerDuty incidents",
                "config_fields": ["integration_key"],
            },
            {
                "type": "webhook",
                "name": "Webhook",
                "description": "POST Augur-compatible events to an HTTP endpoint",
                "config_fields": ["url", "headers", "timeout_seconds"],
            },
        ]
    }


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "app.main:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.debug,
    )
