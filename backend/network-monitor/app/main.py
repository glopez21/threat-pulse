from contextlib import asynccontextmanager

from fastapi import FastAPI, Response
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1 import correlation, dashboard, detect, detection, scanner, traffic, vuln, wifi
from app.core.database import close_db, init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await close_db()


from app.metrics import setup_metrics  # noqa: E402

app = FastAPI(
    title="Network Security Monitor",
    description="Network security monitoring and intrusion detection",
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

app.include_router(traffic.router, prefix="/api/v1/traffic", tags=["traffic"])
app.include_router(detection.router, prefix="/api/v1/detection", tags=["detection"])
app.include_router(dashboard.router, prefix="/api/v1/dashboard", tags=["dashboard"])
app.include_router(scanner.router, prefix="/api/v1/scanner", tags=["scanner"])
app.include_router(vuln.router, prefix="/api/v1/vuln", tags=["vulnerability"])
app.include_router(detect.router, prefix="/api/v1/detect", tags=["detect"])
app.include_router(wifi.router, prefix="/api/v1/wifi", tags=["wifi"])
app.include_router(correlation.router, prefix="/api/v1/siem", tags=["siem"])


@app.get("/")
async def root():
    return {"message": "Network Security Monitor API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "network-monitor"}


@app.get("/metrics")
async def metrics():
    from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
