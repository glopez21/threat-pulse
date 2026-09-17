import logging
from contextlib import asynccontextmanager

from alerting.publisher import close_redis, init_redis
from api.router import router
from db.database import init_db
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from worker import ueba_worker

logger = logging.getLogger("ueba")


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    try:
        from db.database import engine as _engine

        async with _engine.begin() as conn:
            await conn.execute(
                text(
                    """
                    ALTER TABLE ueba_alerts
                        ADD COLUMN IF NOT EXISTS analyst VARCHAR(100),
                        ADD COLUMN IF NOT EXISTS analyst_notes TEXT,
                        ADD COLUMN IF NOT EXISTS analyzed_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS assigned_to VARCHAR(100),
                        ADD COLUMN IF NOT EXISTS assigned_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS deferred_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ,
                        ADD COLUMN IF NOT EXISTS deferred_to VARCHAR(50);
                    """
                )
            )
    except Exception as e:
        logger.warning(f"Could not ensure schema for ueba_alerts: {e}")
    await init_redis()
    await ueba_worker.start()
    yield
    await ueba_worker.stop()
    await close_redis()


from metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title="UEBA Service",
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

app.include_router(router, prefix="/api/v1")


@app.get("/health")
async def health():
    return {"status": "ok"}
