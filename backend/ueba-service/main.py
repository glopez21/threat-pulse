from contextlib import asynccontextmanager

from alerting.publisher import close_redis, init_redis
from api.router import router
from db.database import init_db
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from worker import ueba_worker


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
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
