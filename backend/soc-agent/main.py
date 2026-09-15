from contextlib import asynccontextmanager

from api.router import router
from db.database import close_db, init_db
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from watcher.redis_watcher import AlertWatcher


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    watcher = AlertWatcher()
    await watcher.start()
    yield
    await watcher.stop()
    await close_db()


app = FastAPI(
    title="ThreatPulse SOC Agent",
    description="Autonomous SOC Analyst Agent",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(router, prefix="/api/agent")


@app.get("/health")
async def health():
    return {"status": "ok", "service": "soc-agent"}
