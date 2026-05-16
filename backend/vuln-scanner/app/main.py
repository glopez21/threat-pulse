from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.core.database import init_db, close_db
from app.api.v1 import scans, vulnerabilities


@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    yield
    await close_db()


app = FastAPI(
    title="Vulnerability Scanner",
    description="Automated vulnerability assessment and scanning",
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

app.include_router(scans.router, prefix="/api/v1/scans", tags=["scans"])
app.include_router(
    vulnerabilities.router, prefix="/api/v1/vulnerabilities", tags=["vulnerabilities"]
)


@app.get("/")
async def root():
    return {"message": "Vulnerability Scanner API", "docs": "/docs"}


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "vuln-scanner"}
